//! Universal storage tiers for stateful workloads.
//!
//! Layers:
//! - [`inventory`] — read-only host probe (block devices, LVM, mounts).
//! - [`classify`] — pure tier/class derivation (unit-testable).
//! - [`plan`] — Order/Improve guides + JSON for placement Advisor.
//! - [`prepare`] — opt-in VG creation (Phase C).
//!
//! Safety: no partitioning, no system-RAID mutation. Mutations are opt-in only.

pub mod classify;
pub mod cli;
pub mod inventory;
pub mod plan;
pub mod prepare;
pub mod profile;

pub use classify::{StorageClass, StoragePlanSummary, StorageTier, classify};
pub use inventory::{BlockDevice, RaidSet, StorageInventory};
pub use profile::{NodeStorageProfile, build_node_profile};

/// Data root convention for all stateful volumes (stable across tier upgrades).
pub const DATA_ROOT: &str = "/var/lib/amiterra/data";

/// StorageClass name contract for passports (stable across provisioner swap).
pub const LOCAL_SC_NAME: &str = "amiterra-local";

/// Node label: storage class (shared-root | local-lvm | nvme-topolvm).
pub const LABEL_CLASS: &str = "amiterra.io/storage-class";
/// Node label: storage tier (s0 | s1 | s2).
pub const LABEL_TIER: &str = "amiterra.io/storage-tier";
/// Node label: policy flags (e.g. backup-required).
pub const LABEL_POLICY: &str = "amiterra.io/storage-policy";

/// Subdirectories created under [`DATA_ROOT`].
pub const DATA_SUBDIRS: &[&str] = &["postgres", "clickhouse", "redis", "scratch"];

/// Ensure the universal data root layout exists (Phase A, safe mkdir).
pub fn ensure_data_root(root: &std::path::Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    let mut created = Vec::new();
    for sub in DATA_SUBDIRS {
        let p = root.join(sub);
        if !p.exists() {
            std::fs::create_dir_all(&p)?;
            created.push(p);
        }
    }
    Ok(created)
}

/// StorageClass manifest for K3s auto-deploy (`/var/lib/rancher/k3s/server/manifests`).
/// Name is the stable passport contract [`LOCAL_SC_NAME`]; provisioner is local-path
/// compatible (WaitForFirstConsumer) so tier upgrades can swap internals later.
pub fn local_storageclass_yaml(data_root: &str) -> String {
    format!(
        r#"# Amiterra Universal Storage
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: {LOCAL_SC_NAME}
  labels:
    app.kubernetes.io/part-of: amiterra
    {LABEL_CLASS}: shared-root
provisioner: rancher.io/local-path
volumeBindingMode: WaitForFirstConsumer
# Retain (not Delete): stateful workloads on this class carry backup-required
# policy — a deleted PVC must not silently wipe the underlying directory.
reclaimPolicy: Retain
parameters:
  path: {data_root}
"#
    )
}

/// local-path-provisioner stack for [`LOCAL_SC_NAME`] (K3s auto-deploy).
///
/// k3s ships its own local-path addon, but our baseline disables it
/// (`local-storage` in the k3s disable list) and its default path is not our
/// data root. The platform therefore owns the provisioner (image is in the
/// airgap set) and points it at [`DATA_ROOT`] — the StorageClass name stays
/// the stable contract while internals may be swapped by tier upgrades.
pub fn local_path_provisioner_yaml(data_root: &str) -> String {
    // NB: no format!() — the manifest body contains JSON braces.
    // Mirrors the upstream local-path-provisioner v0.0.37 manifest (the
    // `start` subcommand and the setup/teardown/helperPod config entries are
    // required), narrowed to our data root and RBAC.
    let raw = r#"# Amiterra local-path provisioner (owns amiterra-local volumes)
apiVersion: v1
kind: ServiceAccount
metadata:
  name: amiterra-local-path-provisioner
  namespace: kube-system
  labels:
    app.kubernetes.io/part-of: amiterra
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: local-path-provisioner-service-account
  namespace: kube-system
  labels:
    app.kubernetes.io/part-of: amiterra
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: amiterra-local-path-provisioner
  namespace: kube-system
  labels:
    app.kubernetes.io/part-of: amiterra
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list", "watch", "create", "patch", "update", "delete"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: amiterra-local-path-provisioner
  namespace: kube-system
  labels:
    app.kubernetes.io/part-of: amiterra
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: amiterra-local-path-provisioner
subjects:
  - kind: ServiceAccount
    name: amiterra-local-path-provisioner
    namespace: kube-system
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: amiterra-local-path-provisioner
  labels:
    app.kubernetes.io/part-of: amiterra
rules:
  - apiGroups: [""]
    resources: [nodes, persistentvolumeclaims, configmaps, pods, pods/log]
    verbs: [get, list, watch]
  - apiGroups: [""]
    resources: [persistentvolumes]
    verbs: [get, list, watch, create, patch, update, delete]
  - apiGroups: [""]
    resources: [events]
    verbs: [create, patch]
  - apiGroups: ["storage.k8s.io"]
    resources: [storageclasses]
    verbs: [get, list, watch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: amiterra-local-path-provisioner
  labels:
    app.kubernetes.io/part-of: amiterra
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: amiterra-local-path-provisioner
subjects:
  - kind: ServiceAccount
    name: amiterra-local-path-provisioner
    namespace: kube-system
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: local-path-config
  namespace: kube-system
  labels:
    app.kubernetes.io/part-of: amiterra
data:
  config.json: |
    {
      "nodePathMap": [
        {
          "node": "DEFAULT_PATH_FOR_NON_LISTED_NODES",
          "paths": ["DATA_ROOT_PLACEHOLDER"]
        }
      ]
    }
  setup: |-
    #!/bin/sh
    set -eu
    # The platform workload contract runs as uid 10001 (non-root): the data
    # directory must be created owned by it, or initdb cannot chmod it.
    mkdir -m 0700 -p "$VOL_DIR"
    chown 10001:10001 "$VOL_DIR"
  teardown: |-
    #!/bin/sh
    set -eu
    rm -rf "$VOL_DIR"
  helperPod.yaml: |-
    apiVersion: v1
    kind: Pod
    metadata:
      name: helper-pod
    spec:
      priorityClassName: system-node-critical
      tolerations:
        - key: node.kubernetes.io/disk-pressure
          operator: Exists
          effect: NoSchedule
      containers:
      - name: helper-pod
        image: docker.io/library/busybox
        imagePullPolicy: IfNotPresent
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: amiterra-local-path-provisioner
  namespace: kube-system
  labels:
    app.kubernetes.io/part-of: amiterra
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: amiterra-local-path-provisioner
  template:
    metadata:
      labels:
        app.kubernetes.io/name: amiterra-local-path-provisioner
    spec:
      serviceAccountName: amiterra-local-path-provisioner
      containers:
        - name: provisioner
          image: rancher/local-path-provisioner:v0.0.37
          command:
            - local-path-provisioner
            - --debug
            - start
            - --config
            - /etc/config/config.json
            - --helper-pod-file
            - /etc/config/helperPod.yaml
          volumeMounts:
            - name: config
              mountPath: /etc/config/
          env:
            - name: POD_NAMESPACE
              valueFrom:
                fieldRef:
                  fieldPath: metadata.namespace
            - name: CONFIG_MOUNT_PATH
              value: /etc/config/
          securityContext:
            runAsNonRoot: true
            runAsUser: 65532
      volumes:
        - name: config
          configMap:
            name: local-path-config
"#;
    raw.replace("DATA_ROOT_PLACEHOLDER", data_root)
}

/// Node labels to apply after cluster start (printed + applied via kubectl when possible).
///
/// `storage-policy` is only meaningful on s0
/// (`backup-required`); higher tiers must not carry a policy label.
pub fn node_labels(
    class: &classify::StorageClass,
    tier: &classify::StorageTier,
    policy: &str,
) -> Vec<(&'static str, String)> {
    let mut labels = vec![
        (LABEL_CLASS, class.as_str().to_string()),
        (LABEL_TIER, tier.as_str().to_string()),
    ];
    if *tier == classify::StorageTier::S0 {
        labels.push((LABEL_POLICY, policy.to_string()));
    }
    labels
}

/// Re-classify the host and push fresh tier labels to the node (best-effort).
///
/// Called after `storage prepare`/`activate` and at the end of `ami init`, so a
/// tier change is visible in the same run instead of "on next init".
pub fn refresh_node_labels() {
    let inv = inventory::StorageInventory::probe().unwrap_or_default();
    let summary = classify::classify(&inv);
    let hostname = std::process::Command::new("hostname")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "localhost".into());
    for (key, val) in node_labels(
        &summary.storage_class,
        &summary.tier,
        &summary.policy_label(),
    ) {
        let arg = format!("{key}={val}");
        let _ = std::process::Command::new("k3s")
            .args(["kubectl", "label", "node", &hostname, &arg, "--overwrite"])
            .output();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::classify::{StorageClass, StorageTier};

    #[test]
    fn local_path_provisioner_targets_data_root() {
        let y = local_path_provisioner_yaml("/var/lib/amiterra/data");
        assert!(y.contains("rancher/local-path-provisioner"));
        assert!(y.contains("DEFAULT_PATH_FOR_NON_LISTED_NODES"));
        assert!(y.contains("/var/lib/amiterra/data"));
        assert!(y.contains("name: local-path-config"));
        assert!(y.contains("POD_NAMESPACE"));
        // helper-pod wiring: file-based helper spec + the SA it references
        assert!(y.contains("--helper-pod-file"));
        assert!(y.contains("local-path-provisioner-service-account"));
        assert!(y.contains("chown 10001:10001"));
        // v0.0.37 CLI requires the `start` subcommand before --config.
        assert!(y.contains("- start"));
        assert!(y.contains("helperPod.yaml"));
        assert!(y.contains("teardown"));
    }

    #[test]
    fn storageclass_yaml_contains_contract_names() {
        let y = local_storageclass_yaml("/var/lib/amiterra/data");
        assert!(y.contains("name: amiterra-local"));
        assert!(y.contains("path: /var/lib/amiterra/data"));
        assert!(y.contains("WaitForFirstConsumer"));
    }

    #[test]
    fn ensure_data_root_creates_layout() {
        let dir = std::env::temp_dir().join("amiterra-storage-test-root");
        let _ = std::fs::remove_dir_all(&dir);
        let created = ensure_data_root(&dir).unwrap();
        assert!(created.len() >= 4);
        assert!(dir.join("postgres").is_dir());
        assert!(dir.join("scratch").is_dir());
        // idempotent
        assert!(ensure_data_root(&dir).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_labels_stable() {
        let labels = node_labels(
            &StorageClass::SharedRoot,
            &StorageTier::S0,
            "backup-required",
        );
        assert_eq!(labels[0].1, "shared-root");
        assert_eq!(labels[1].1, "s0");
        assert_eq!(labels[2].1, "backup-required");
    }

    #[test]
    fn node_labels_omit_policy_above_s0() {
        let labels = node_labels(&StorageClass::LocalLvm, &StorageTier::S1, "none");
        assert_eq!(labels.len(), 2, "storage-policy is s0-only");
        assert!(labels.iter().all(|(k, _)| *k != LABEL_POLICY));
    }
}
