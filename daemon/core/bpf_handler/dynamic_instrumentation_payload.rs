//! Module for dynamic instrumentation payloads.

use uprobestats_bridge_service_aidl::aidl::com::android::uprobestats::{
    Entry::Entry, Value::Value,
};

/// The ID of the payload shape. Explicitly assigned for clarity to non-Rust teams.
#[derive(Clone, Copy, Debug)]
#[repr(i32)]
pub enum DynamicInstrumentationPayloadId {
    /// Binder transaction event.
    BinderTransaction = 1,
    /// Disabled launcher activity event.
    DisabledLauncherActivity = 2,
    /// Bind service with BAL flags event.
    BindAllowBackgroundActivityStarts = 3,
    /// Runtime permission grant event.
    RuntimePermissionGrant = 4,
    /// Generic instrumentation object v1 event.
    GenericMethodCallV1 = 5,
}

/// Represents an argument for a generic instrumentation object.
#[derive(Debug)]
pub struct GenericMethodArgumentV1 {
    /// The 0-based position of the argument in the method signature.
    pub position: i32,
    /// The value of the argument.
    pub value: Value,
}

/// The strongly-typed schema for each dynamic instrumentation payload.
#[derive(Debug)]
pub enum DynamicInstrumentationPayload {
    /// Binder transaction event.
    BinderTransaction {
        /// The name of the interface.
        interface_name: String,
        /// The transaction code.
        code: i32,
    },
    /// Disabled launcher activity event.
    DisabledLauncherActivity {
        /// The package name of the disabled activity.
        package_name: String,
        /// The class name of the disabled activity.
        class_name: String,
        /// The package name of the app that disabled it.
        calling_package_name: String,
    },
    /// Bind service with BAL flags event.
    BindAllowBackgroundActivityStarts {
        /// The package name of the app binding the service.
        calling_package: String,
        /// The package of the intent.
        intent_package: String,
        /// The action of the intent.
        intent_action: String,
        /// The component package name.
        intent_component_name_package: String,
        /// The component class name.
        intent_component_name_class: String,
    },
    /// Runtime permission grant event.
    RuntimePermissionGrant {
        /// The name of the permission granted.
        permission_name: String,
    },
    /// Generic instrumentation object v1 event.
    GenericMethodCallV1 {
        /// The name of the class being called.
        class_name: String,
        /// The name of the method being called.
        method_name: String,
        /// The arguments passed to the method.
        arguments: Vec<GenericMethodArgumentV1>,
    },
}

impl DynamicInstrumentationPayload {
    /// Consumes the payload and converts it into the wire format expected by the AIDL service.
    /// Returns the integer ID and the Vec of Entries.
    pub fn into_wire_format(self) -> (i32, Vec<Entry>) {
        match self {
            Self::BinderTransaction { interface_name, code } => (
                DynamicInstrumentationPayloadId::BinderTransaction as i32,
                vec![
                    Entry {
                        key: "INTERFACE_NAME".to_string(),
                        value: Value::StringValue(interface_name),
                    },
                    Entry { key: "CODE".to_string(), value: Value::IntValue(code) },
                ],
            ),
            Self::DisabledLauncherActivity { package_name, class_name, calling_package_name } => (
                DynamicInstrumentationPayloadId::DisabledLauncherActivity as i32,
                vec![
                    Entry {
                        key: "PACKAGE_NAME".to_string(),
                        value: Value::StringValue(package_name),
                    },
                    Entry { key: "CLASS_NAME".to_string(), value: Value::StringValue(class_name) },
                    Entry {
                        key: "CALLING_PACKAGE_NAME".to_string(),
                        value: Value::StringValue(calling_package_name),
                    },
                ],
            ),
            Self::BindAllowBackgroundActivityStarts {
                calling_package,
                intent_package,
                intent_action,
                intent_component_name_package,
                intent_component_name_class,
            } => (
                DynamicInstrumentationPayloadId::BindAllowBackgroundActivityStarts as i32,
                vec![
                    Entry {
                        key: "CALLING_PACKAGE".to_string(),
                        value: Value::StringValue(calling_package),
                    },
                    Entry {
                        key: "INTENT_PACKAGE".to_string(),
                        value: Value::StringValue(intent_package),
                    },
                    Entry {
                        key: "INTENT_ACTION".to_string(),
                        value: Value::StringValue(intent_action),
                    },
                    Entry {
                        key: "INTENT_COMPONENT_NAME_PACKAGE".to_string(),
                        value: Value::StringValue(intent_component_name_package),
                    },
                    Entry {
                        key: "INTENT_COMPONENT_NAME_CLASS".to_string(),
                        value: Value::StringValue(intent_component_name_class),
                    },
                ],
            ),
            Self::RuntimePermissionGrant { permission_name } => (
                DynamicInstrumentationPayloadId::RuntimePermissionGrant as i32,
                vec![Entry {
                    key: "PERMISSION_NAME".to_string(),
                    value: Value::StringValue(permission_name),
                }],
            ),
            Self::GenericMethodCallV1 { class_name, method_name, arguments } => {
                let mut entries = vec![
                    Entry { key: "CLASS_NAME".to_string(), value: Value::StringValue(class_name) },
                    Entry {
                        key: "METHOD_NAME".to_string(),
                        value: Value::StringValue(method_name),
                    },
                ];
                for arg in arguments {
                    let pos = arg.position;
                    entries
                        .push(Entry { key: "POSITION".to_string(), value: Value::IntValue(pos) });
                    entries.push(Entry { key: "VALUE".to_string(), value: arg.value });
                }
                (DynamicInstrumentationPayloadId::GenericMethodCallV1 as i32, entries)
            }
        }
    }
}
