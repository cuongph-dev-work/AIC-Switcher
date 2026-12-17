use super::Telemetry;
use crate::app_state::AppController;
use crate::models::ops::OpsArea;
use std::sync::Arc;

pub fn start_app_worker(controller: &AppController) {
    let Some(db) = controller.ops.db.as_ref() else {
        return;
    };
    let (producer, writer) = Telemetry::channel(Arc::clone(db));
    if controller.runtime.telemetry.set(producer).is_err() {
        return;
    }
    let registry_runtime = Arc::downgrade(&controller.runtime);
    let registry = Arc::new(move || {
        registry_runtime
            .upgrade()
            .map(|runtime| {
                runtime
                    .model_registry
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    });
    let (changed_ops, changed_runtime, changed_sink) = (
        Arc::downgrade(&controller.ops),
        Arc::downgrade(&controller.runtime),
        Arc::clone(&controller.sink),
    );
    let changed = Arc::new(move || {
        if let (Some(ops), Some(runtime)) = (changed_ops.upgrade(), changed_runtime.upgrade()) {
            for area in [OpsArea::Usage, OpsArea::Today] {
                ops.changed(area, Arc::clone(&changed_sink), Arc::clone(&runtime));
            }
        }
    });
    let handle = tauri::async_runtime::spawn(writer.run(registry, changed));
    controller.register_telemetry_worker(handle);
}
