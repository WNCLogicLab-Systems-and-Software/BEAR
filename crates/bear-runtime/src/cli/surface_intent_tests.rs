use crate::ai::provider::MockAIProvider;
use crate::cli::ai_command::AICommand;
use crate::cli::intent_router::{SurfaceRoute, route_surface_ai_input};
use crate::runtime::manager::RuntimeManager;
use crate::runtime::operation_registry::OperationId;

#[test]
fn surface_denies_natural_language_application_launch_before_dispatch() {
    let provider = MockAIProvider::new(
        r#"{"operation":"application_launch","confidence":95,"arguments":"Steam"}"#,
    );
    let mut runtime = RuntimeManager::new();

    let route = route_surface_ai_input(
        AICommand::new("Open Steam for me."),
        &mut runtime,
        &provider,
    );

    assert!(matches!(
        route,
        SurfaceRoute::EffectDenied {
            operation: OperationId::ApplicationLaunch
        }
    ));
}

#[test]
fn surface_denies_natural_language_game_launch_before_dispatch() {
    let provider =
        MockAIProvider::new(r#"{"operation":"game_launch","confidence":95,"arguments":"Skyrim"}"#);
    let mut runtime = RuntimeManager::new();

    let route = route_surface_ai_input(
        AICommand::new("Launch Skyrim for me."),
        &mut runtime,
        &provider,
    );

    assert!(matches!(
        route,
        SurfaceRoute::EffectDenied {
            operation: OperationId::GameLaunch
        }
    ));
}
