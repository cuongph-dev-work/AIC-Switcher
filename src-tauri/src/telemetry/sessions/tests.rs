use super::*;
use axum::http::HeaderMap;
use serde_json::json;

#[test]
fn session_identity_requires_explicit_consistent_bounded_id() {
    let mut headers = HeaderMap::new();
    let body = json!({"prompt_cache_key":"not-a-session","input":"not-a-session"});
    assert_eq!(explicit_session(&headers, &body), None);
    headers.insert("session_id", "  synthetic-session  ".parse().unwrap());
    assert_eq!(explicit_session(&headers, &body), Some("synthetic-session"));
    assert_eq!(
        explicit_session(&headers, &json!({"metadata":{"session_id":"different"}})),
        None
    );
    assert_eq!(
        explicit_session(
            &headers,
            &json!({"metadata":{"session_id":"synthetic-session","sessionId":"synthetic-session"}})
        ),
        Some("synthetic-session")
    );
    headers.append("session_id", "different".parse().unwrap());
    assert_eq!(explicit_session(&headers, &body), None);
    headers.clear();
    assert_eq!(
        explicit_session(
            &headers,
            &json!({"metadata":{"session_id":"x".repeat(256)}})
        ),
        Some("x".repeat(256).as_str())
    );
    assert_eq!(
        explicit_session(
            &headers,
            &json!({"metadata":{"session_id":"x".repeat(257)}})
        ),
        None
    );
    assert_eq!(
        explicit_session(
            &headers,
            &json!({"metadata":{"session_id":false,"sessionId":"valid"}})
        ),
        None
    );
}

fn admit(
    tracker: &Arc<SessionTracker>,
    context: Context,
    session: &str,
    model: &str,
) -> SessionAdmission {
    let mut admission = tracker.admit(context);
    admission.resolve(
        &HeaderMap::new(),
        &json!({"metadata":{"session_id":session}}),
        model,
        context,
    );
    admission
}

fn tag(admission: SessionAdmission, context: Context) -> Option<String> {
    admission.complete(context, |tag, _| tag)
}

#[test]
fn session_hmac_is_ephemeral_and_cuts_on_epoch_and_generation() {
    let a = Arc::new(SessionTracker::new());
    let b = Arc::new(SessionTracker::new());
    let ctx = Context {
        epoch: 0,
        generation: 0,
    };
    let first = tag(admit(&a, ctx, "private-session", "gpt-5.4"), ctx).unwrap();
    assert_eq!(first.len(), 64);
    assert!(!first.contains("private-session"));
    assert_eq!(
        tag(admit(&a, ctx, "private-session", "gpt-5.4"), ctx),
        Some(first.clone())
    );
    assert_ne!(
        tag(admit(&b, ctx, "private-session", "gpt-5.4"), ctx),
        Some(first.clone())
    );
    let next = Context {
        epoch: 0,
        generation: 1,
    };
    assert_ne!(
        tag(admit(&a, next, "private-session", "gpt-5.4"), next),
        Some(first.clone())
    );
    let cleared = Context {
        epoch: 1,
        generation: 1,
    };
    assert_ne!(
        tag(admit(&a, cleared, "private-session", "gpt-5.4"), cleared),
        Some(first)
    );
}

#[test]
fn session_models_are_separate_and_unknown_model_cuts_identity_chain() {
    let tracker = Arc::new(SessionTracker::new());
    let ctx = Context {
        epoch: 0,
        generation: 0,
    };
    let first = tag(admit(&tracker, ctx, "one", "gpt-5.4"), ctx).unwrap();
    let model_a = admit(&tracker, ctx, "one", "gpt-5.4");
    let model_b = admit(&tracker, ctx, "one", "gpt-5.3");
    assert_eq!(tag(model_a, ctx), Some(first.clone()));
    assert_ne!(tag(model_b, ctx), Some(first.clone()));
    assert_eq!(tag(admit(&tracker, ctx, "one", "unknown"), ctx), None);
    assert_ne!(
        tag(admit(&tracker, ctx, "one", "gpt-5.4"), ctx),
        Some(first)
    );
}

#[test]
fn session_tracker_bounds_active_and_cached_keys_without_rejoining_evicted_chain() {
    let tracker = Arc::new(SessionTracker::new());
    let ctx = Context {
        epoch: 0,
        generation: 0,
    };
    let prior = tag(admit(&tracker, ctx, "one", "gpt-5.4"), ctx).unwrap();
    for index in 0..SEGMENT_LIMIT {
        tag(admit(&tracker, ctx, &format!("s-{index}"), "gpt-5.4"), ctx);
    }
    assert!(tracker.book.lock().unwrap().segments.len() <= SEGMENT_LIMIT);
    assert_ne!(
        tag(admit(&tracker, ctx, "one", "gpt-5.4"), ctx),
        Some(prior)
    );
    let active: Vec<_> = (0..ACTIVE_LIMIT)
        .map(|index| admit(&tracker, ctx, &format!("active-{index}"), "gpt-5.4"))
        .collect();
    let overflow = admit(&tracker, ctx, "overflow", "gpt-5.4");
    assert_eq!(tracker.book.lock().unwrap().active.len(), ACTIVE_LIMIT);
    for admission in active {
        assert_eq!(tag(admission, ctx), None);
    }
    assert_eq!(tag(overflow, ctx), None);
    assert!(tag(admit(&tracker, ctx, "fresh", "gpt-5.4"), ctx).is_some());
}

#[test]
fn session_overlap_invalidates_whole_group_and_cuts_only_that_key() {
    let tracker = Arc::new(SessionTracker::new());
    let ctx = Context {
        epoch: 0,
        generation: 0,
    };
    let prior = tag(admit(&tracker, ctx, "one", "gpt-5.4"), ctx).unwrap();
    let independent = tag(admit(&tracker, ctx, "two", "gpt-5.4"), ctx).unwrap();
    let first = admit(&tracker, ctx, "one", "gpt-5.4");
    let second = admit(&tracker, ctx, "one", "gpt-5.4");
    let other = admit(&tracker, ctx, "two", "gpt-5.4");
    assert_eq!(tag(first, ctx), None);
    assert_eq!(tag(second, ctx), None);
    assert_eq!(tag(other, ctx), Some(independent));
    assert_ne!(
        tag(admit(&tracker, ctx, "one", "gpt-5.4"), ctx),
        Some(prior)
    );
}

#[test]
fn session_pending_body_cannot_publish_a_false_nonoverlap_pair() {
    let tracker = Arc::new(SessionTracker::new());
    let ctx = Context {
        epoch: 0,
        generation: 0,
    };
    let prior = tag(admit(&tracker, ctx, "one", "gpt-5.4"), ctx).unwrap();
    let first = admit(&tracker, ctx, "one", "gpt-5.4");
    let mut pending = tracker.admit(ctx);
    assert_eq!(tag(first, ctx), None);
    pending.resolve(
        &HeaderMap::new(),
        &json!({"metadata":{"session_id":"one"}}),
        "gpt-5.4",
        ctx,
    );
    assert_eq!(tag(pending, ctx), None);
    assert_ne!(
        tag(admit(&tracker, ctx, "one", "gpt-5.4"), ctx),
        Some(prior)
    );
}
