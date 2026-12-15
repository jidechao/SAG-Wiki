//! Multi-tenant scoped Q&A (`POST /v1/ask`, sync JSON & SSE streaming) and
//! tenant-isolated conversation history endpoints.
use super::{
    response,
    tenant::{Permission, TenantContext},
    ApiError, HttpResponse,
};
use crate::{
    agent, mcp, models, sag_mcp,
    service::Service,
    store,
};
use futures_util::stream;
use http_body_util::{BodyExt, Limited, StreamBody};
use hyper::{
    body::{Bytes, Frame, Incoming},
    header, Request, Response, StatusCode,
};
use sag_protocol::types::{Candidate, Conversation, Message, ModelAuthMode, ToolCallRecord};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    convert::Infallible,
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{sync::mpsc, time::Instant};
use tokio_util::sync::CancellationToken;

const MAX_ASK_BODY: usize = 256 * 1024;
const MAX_QUESTION_CHARS: usize = 4000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AskRequest {
    question: String,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    conversation_id: Option<String>,
    #[serde(default)]
    stream: bool,
}

fn format_evidence_item(
    index: usize,
    candidate: &Candidate,
    tenant: &TenantContext,
    data_dir: &Path,
) -> Value {
    let raw_path = candidate
        .source_path
        .as_deref()
        .unwrap_or(&candidate.path);
    let logical = tenant
        .to_logical_path(data_dir, Path::new(raw_path))
        .unwrap_or_else(|| candidate.title.clone());
    json!({
        "id": index + 1,
        "path": logical,
        "heading": candidate.heading,
        "start_line": candidate.start_line,
        "end_line": candidate.end_line,
        "content": candidate.content,
        "score": candidate.score
    })
}

fn format_evidence_list(
    items: &[Candidate],
    tenant: &TenantContext,
    data_dir: &Path,
) -> Vec<Value> {
    items
        .iter()
        .enumerate()
        .map(|(i, c)| format_evidence_item(i, c, tenant, data_dir))
        .collect()
}

fn sse_frame(event: &str, payload: &Value) -> String {
    format!(
        "event: {event}\ndata: {}\n\n",
        serde_json::to_string(payload).unwrap_or_else(|_| "{}".into())
    )
}

struct PreparedAsk {
    conversation: Conversation,
    history: Vec<Message>,
    scope: Vec<String>,
    settings: sag_protocol::types::Settings,
    answer_key: String,
    stream: bool,
}

fn prepare_ask(
    service: &Service,
    tenant: &TenantContext,
    input: AskRequest,
) -> Result<PreparedAsk, ApiError> {
    let question = input.question.trim().to_owned();
    let chars = question.chars().count();
    if chars == 0 || chars > MAX_QUESTION_CHARS {
        return Err(ApiError::bad("question 长度需为 1–4000 个字符"));
    }

    let settings = service.store.settings().map_err(ApiError::internal)?;
    if settings.answer.model.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "model_unconfigured",
            "尚未配置问答模型，请先在服务端配置问答模型",
        ));
    }
    let answer_key = if settings.answer.auth_mode == ModelAuthMode::None {
        String::new()
    } else {
        models::secret(&service.data_dir, "answer").map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "model_unconfigured",
                "问答模型缺少 API Key，请先在服务端配置",
            )
        })?
    };

    // Resolve authorized search scope strictly inside the user's grants & org sandbox
    let requested_abs = if input.paths.is_empty() {
        Vec::new()
    } else {
        tenant.resolve_requested_logical_paths(&service.data_dir, &input.paths, Permission::Read)?
    };
    let effective = tenant.effective_key_scope(&service.data_dir, &service.store)?;
    let scope = match effective {
        Some(key_scope) => {
            let (files, _) =
                key_scope.search_scope(&service.store, &requested_abs, &input.exclude)?;
            files
        }
        None => {
            if !input.paths.is_empty() {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "path_not_allowed",
                    "目录不在此用户允许的知识库范围内或尚未建立索引",
                ));
            }
            Vec::new()
        }
    };

    // Load or initialize tenant-isolated conversation
    let conversation = match input.conversation_id {
        Some(ref id) if !id.trim().is_empty() => {
            let trimmed = id.trim();
            match service
                .store
                .get_tenant_conversation(trimmed, &tenant.org_id, &tenant.user_id)
                .map_err(ApiError::internal)?
            {
                Some(existing) => existing,
                None => {
                    return Err(ApiError::new(
                        StatusCode::NOT_FOUND,
                        "conversation_not_found",
                        "会话不存在或无权访问",
                    ));
                }
            }
        }
        _ => Conversation {
            id: uuid::Uuid::new_v4().to_string(),
            title: question.chars().take(40).collect(),
            messages: vec![],
            updated: store::now(),
            deleted: false,
        },
    };
    let history = conversation.messages.clone();

    let mut conversation = conversation;
    conversation.messages.push(Message {
        help: false,
        created_at: Some(store::now()),
        question: question.clone(),
        answer: String::new(),
        images: vec![],
        image_data: vec![],
        reasoning: String::new(),
        reasoning_blocks: vec![],
        evidence: vec![],
        model: settings.answer.model.clone(),
        scope: scope.clone(),
        references: vec![],
        status: "running".into(),
        error: None,
        retrieval_question: question,
        tool_calls: vec![],
        context: None,
        note_path: None,
    });

    Ok(PreparedAsk {
        conversation,
        history,
        scope,
        settings,
        answer_key,
        stream: input.stream,
    })
}

async fn execute_answer(
    service: Arc<Service>,
    tenant: TenantContext,
    mut prepared: PreparedAsk,
    cancel: CancellationToken,
    started: Instant,
    sse_tx: Option<mpsc::UnboundedSender<String>>,
) -> Result<Value, ApiError> {
    let http = service
        .model_http()
        .client(&prepared.settings.model_proxy)
        .map_err(ApiError::internal)?;

    let mut mcp_session = mcp::McpSession::open_with_proxy(
        vec![],
        &http,
        &prepared.settings.model_proxy,
        prepared.settings.timeout_secs,
        &cancel,
        &Default::default(),
    )
    .await
    .map_err(ApiError::internal)?;

    let enabled: Vec<String> = sag_mcp::NAMES.iter().map(|n| (*n).into()).collect();
    let progress_tx = sse_tx.clone();
    mcp_session
        .attach_sag(sag_mcp::SagTools {
            store: service.store.clone(),
            http: service.model_http().clone(),
            data_dir: service.data_dir.clone(),
            settings: prepared.settings.clone(),
            scope: prepared.scope.clone(),
            references: vec![],
            enabled,
            cancel: cancel.clone(),
            progress: Arc::new(move |stage, count| {
                if let Some(ref tx) = progress_tx {
                    let _ = tx.send(sse_frame(
                        "stage",
                        &json!({ "stage": stage, "count": count }),
                    ));
                }
            }),
        })
        .await
        .map_err(ApiError::internal)?;

    let spill_dir = service
        .data_dir
        .join("tool-results")
        .join(&prepared.conversation.id);
    let profile = prepared
        .settings
        .model_profiles
        .get(&prepared.settings.answer.model)
        .cloned()
        .unwrap_or_default();

    let message = prepared
        .conversation
        .messages
        .last_mut()
        .expect("current message pushed");
    let data_dir = service.data_dir.clone();
    let tenant_for_notify = tenant.clone();
    let notify_tx = sse_tx.clone();

    let notify = move |stage: &str,
                       delta: Option<agent::AnswerDelta<'_>>,
                       count: usize,
                       tool: Option<(&ToolCallRecord, bool)>| {
        let Some(ref tx) = notify_tx else {
            return;
        };
        if let Some((call, finished)) = tool {
            let _ = tx.send(sse_frame(
                "tool",
                &json!({
                    "id": call.id,
                    "tool": call.tool_name,
                    "finished": finished,
                    "is_error": call.is_error
                }),
            ));
        }
        match delta {
            Some(agent::AnswerDelta::Append(text)) => {
                let _ = tx.send(sse_frame(
                    "delta",
                    &json!({ "delta": text, "replace": false }),
                ));
            }
            Some(agent::AnswerDelta::Replace(text)) => {
                let _ = tx.send(sse_frame(
                    "delta",
                    &json!({ "delta": text, "replace": true }),
                ));
            }
            Some(agent::AnswerDelta::Reasoning(text, _block)) => {
                let _ = tx.send(sse_frame("reasoning", &json!({ "delta": text })));
            }
            Some(agent::AnswerDelta::Evidence(items)) => {
                let formatted = format_evidence_list(items, &tenant_for_notify, &data_dir);
                let _ = tx.send(sse_frame("evidence", &json!({ "items": formatted })));
            }
            None => {
                if tool.is_none() && !stage.is_empty() {
                    let _ = tx.send(sse_frame(
                        "stage",
                        &json!({ "stage": stage, "count": count }),
                    ));
                }
            }
        }
    };

    let run = agent::answer(
        &http,
        &prepared.settings.answer,
        &prepared.answer_key,
        message,
        &prepared.history,
        prepared.settings.answer_context_tokens,
        prepared
            .settings
            .answer_output_tokens
            .min(prepared.settings.answer_context_tokens / 4),
        prepared.settings.timeout_secs,
        &cancel,
        agent::AgentOptions {
            runtime: Some(&prepared.settings.runtime),
            max_tool_calls: prepared.settings.max_tool_calls,
            sag2_enabled: false,
            system_prompt: &profile.system_prompt,
            mcp: Some(&mcp_session),
            spill_dir: Some(spill_dir),
        },
        |_| async { anyhow::bail!("本地工具应通过内置 SAG MCP 调用") },
        |_, _| async { Ok(false) },
        notify,
    )
    .await;

    if let Err(err) = run {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "ask_failed",
            err.to_string(),
        ));
    }

    message.status = "complete".into();
    let elapsed_ms = started.elapsed().as_millis() as u64;
    if let Some(ctx) = message.context.as_mut() {
        ctx.elapsed_ms = Some(elapsed_ms);
    }
    let answer_text = message.answer.clone();
    let reasoning_text = message.reasoning.clone();
    let evidence_json = format_evidence_list(&message.evidence, &tenant, &service.data_dir);

    prepared.conversation.updated = store::now();
    let conv_id = prepared.conversation.id.clone();
    service
        .store
        .put_tenant_conversation(&prepared.conversation, &tenant.org_id, &tenant.user_id)
        .map_err(ApiError::internal)?;

    Ok(json!({
        "conversation_id": conv_id,
        "answer": answer_text,
        "reasoning": reasoning_text,
        "evidence": evidence_json,
        "elapsed_ms": elapsed_ms
    }))
}

pub(super) async fn handle_ask(
    request: Request<Incoming>,
    service: Arc<Service>,
    tenant: TenantContext,
    cancel: CancellationToken,
    stream_shutdown: CancellationToken,
    started: Instant,
    request_id: String,
) -> Result<HttpResponse, ApiError> {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type
        .split(';')
        .next()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(ApiError::bad("Content-Type 必须为 application/json"));
    }
    let bytes = tokio::time::timeout(
        Duration::from_secs(15),
        Limited::new(request.into_body(), MAX_ASK_BODY).collect(),
    )
    .await
    .map_err(|_| ApiError::bad("请求体接收超时"))?
    .map_err(ApiError::bad)?
    .to_bytes();
    let input: AskRequest = serde_json::from_slice(&bytes).map_err(ApiError::bad)?;
    let prepared = prepare_ask(&service, &tenant, input)?;

    if !prepared.stream {
        let mut payload =
            execute_answer(service, tenant, prepared, cancel, started, None).await?;
        payload["request_id"] = json!(request_id);
        return Ok(response(StatusCode::OK, payload));
    }

    // SSE streaming mode
    let (tx, rx) = mpsc::unbounded_channel::<String>();
    let task_cancel = stream_shutdown.child_token();
    let drop_cancel = task_cancel.clone();
    tokio::spawn(async move {
        match execute_answer(service, tenant, prepared, task_cancel, started, Some(tx.clone())).await
        {
            Ok(mut payload) => {
                payload["request_id"] = json!(request_id);
                let _ = tx.send(sse_frame("done", &payload));
            }
            Err(err) => {
                let _ = tx.send(sse_frame(
                    "error",
                    &json!({ "code": err.code, "message": err.message }),
                ));
            }
        }
    });

    struct CancelOnDrop(CancellationToken);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.cancel();
        }
    }

    let guard = Arc::new(CancelOnDrop(drop_cancel));
    let body_stream = stream::unfold((rx, guard), |(mut rx, guard)| async move {
        rx.recv().await.map(|chunk| {
            (
                Ok::<_, Infallible>(Frame::data(Bytes::from(chunk))),
                (rx, guard),
            )
        })
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-accel-buffering", "no")
        .body(StreamBody::new(body_stream).boxed())
        .unwrap())
}

pub(super) fn list_conversations(
    service: &Service,
    tenant: &TenantContext,
) -> Result<HttpResponse, ApiError> {
    let items = service
        .store
        .tenant_conversations(&tenant.org_id, &tenant.user_id, 100)
        .map_err(ApiError::internal)?;
    let list: Vec<Value> = items
        .into_iter()
        .map(|c| {
            json!({
                "id": c.id,
                "title": c.title,
                "updated": c.updated,
                "message_count": c.messages.len()
            })
        })
        .collect();
    Ok(response(StatusCode::OK, json!({ "conversations": list })))
}

pub(super) fn get_conversation(
    service: &Service,
    tenant: &TenantContext,
    id: &str,
) -> Result<HttpResponse, ApiError> {
    let conv = service
        .store
        .get_tenant_conversation(id, &tenant.org_id, &tenant.user_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "conversation_not_found",
                "会话不存在或无权访问",
            )
        })?;
    let messages: Vec<Value> = conv
        .messages
        .iter()
        .map(|m| {
            json!({
                "created_at": m.created_at,
                "question": m.question,
                "answer": m.answer,
                "reasoning": m.reasoning,
                "status": m.status,
                "evidence": format_evidence_list(&m.evidence, tenant, &service.data_dir)
            })
        })
        .collect();
    Ok(response(
        StatusCode::OK,
        json!({
            "id": conv.id,
            "title": conv.title,
            "updated": conv.updated,
            "messages": messages
        }),
    ))
}

pub(super) fn delete_conversation(
    service: &Service,
    tenant: &TenantContext,
    id: &str,
) -> Result<HttpResponse, ApiError> {
    let deleted = service
        .store
        .delete_tenant_conversation(id, &tenant.org_id, &tenant.user_id)
        .map_err(ApiError::internal)?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "conversation_not_found",
            "会话不存在或无权访问",
        ));
    }
    Ok(response(StatusCode::OK, json!({ "deleted": id })))
}
