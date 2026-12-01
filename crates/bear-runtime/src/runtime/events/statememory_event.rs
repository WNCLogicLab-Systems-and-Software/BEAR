// StateMemory observation handling now lives with StateMemoryRuntimeService so
// the synchronized evidence state and transport worker share one implementation.
//
// Keep this module as the event-layer namespace hook; it intentionally defines
// no additional inherent methods to avoid duplicate runtime APIs.
