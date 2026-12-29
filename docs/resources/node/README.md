# Falcon Node Sensor

> [!IMPORTANT]
> **Announcement:** In January 2027, the Falcon sensor for Linux (DaemonSet), Kubernetes Admission Controller (KAC), and Image Assessment at Runtime (IAR) will be consolidated into Falcon Cluster Guard. Read the [Falcon Cluster Guard Announcement](../../../FALCON_CLUSTER_GUARD.md) to prepare your environment.

> [!NOTE]
> For new deployments, [`FalconClusterGuard`](../clusterguard/README.md) is recommended. It deploys the node sensor, the Cluster Guard Controller, and the Image Analyzer from a single resource. `FalconNodeSensor` remains supported. Do not run a `FalconNodeSensor` alongside a `FalconClusterGuard` with the node sensor enabled, because both deploy a sensor DaemonSet to every node.

## About Falcon Cloud Workload Protection

Learn more at [product page](https://www.crowdstrike.com/cloud-security-products/falcon-cloud-workload-protection/) and [Linux sensor blog](https://www.crowdstrike.com/blog/tech-center/linux-protection/).

## About FalconNodeSensor Custom Resource (CR)
Falcon Operator introduces the FalconNodeSensor Custom Resource (CR) to the cluster. The resource is meant to install, configure, and uninstall the Falcon Linux Sensor on the cluster nodes. This resource deploys a kernel module to the Kubernetes nodes which runs as _privileged_.

### Version Support Matrix

| Operator Version | Sensor Version  | Notes                                                                                |
|------------------|-----------------|--------------------------------------------------------------------------------------|
| v1.15.0          | >= 7.40         | —                                                                                    |
| v1.14.0          | >= 7.40         | Deprecated node backend option. Added new CrowdStrike config volume.                 |
| v1.13.0          | >= 7.35, < 7.40 | —                                                                                    |
| v1.12.1          | >= 7.35, < 7.40 | Added Falcon Data Protection for Cloud support for self-managed Kubernetes clusters. |
| v1.11.0          | >= 7.31, < 7.40 | —                                                                                    |
| v1.10.0          | >= 7.31, < 7.40 | —                                                                                    |
| v1.9.0           | >= 7.31, < 7.40 | Added unified falcon-sensor image path support (non-regionalized).                   |

### FalconNodeSensor CR Configuration using CrowdStrike API Keys

> [!IMPORTANT]
> To start the FalconNodeSensor installation using CrowdStrike API Keys to allow the operator to determine your Falcon Customer ID (CID) as well as pull down the CrowdStrike Falcon Sensor container image, please create the following FalconNodeSensor resource to your cluster. You will need to provide CrowdStrike API Keys and CrowdStrike cloud region for the installation. It is recommended to establish new API credentials for the installation at https://falcon.crowdstrike.com/support/api-clients-and-keys, required permissions are:
> * Falcon Images Download: **Read**
> * Sensor Download: **Read**

Example:
```yaml
apiVersion: falcon.crowdstrike.com/v1alpha1
kind: FalconNodeSensor
metadata:
  name: falcon-node-sensor
spec:
  falconSecret:
    enabled: true
    secretName: falcon-credentials
  falcon_api:
    cloud_region: autodiscover
  node: {}
  falcon: {}
```

### FalconNodeSensor CR Configuration with Falcon Customer ID (CID) and non-CrowdStrike Registry

Example:
```yaml
apiVersion: falcon.crowdstrike.com/v1alpha1
kind: FalconNodeSensor
metadata:
  name: falcon-node-sensor
spec:
  falcon:
    cid: PLEASE_FILL_IN
  node:
    image: myregistry/project/image:version
```

### FalconNodeSensor Reference Manual

#### Falcon API Settings
| Spec                     | Description                                                                                                                                                                                                                          |
|:-------------------------|:-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| falcon_api.client_id     | **No longer supported;** set `falcon-client-id` in the [`falconSecret` Secret](#falcon-secret-settings) instead. |
| falcon_api.client_secret | **No longer supported;** set `falcon-client-secret` in the [`falconSecret` Secret](#falcon-secret-settings) instead. |
| falcon_api.cloud_region  | (optional) CrowdStrike cloud region (allowed values: autodiscover, us-1, us-2, us-3, eu-1, us-gov-1, us-gov-2);<br> Falcon API credentials or [Falcon Secret with credentials](#falcon-secret-settings) are required if `cloud_region: autodiscover`;<br> `autodiscover` cannot be used for us-gov-1 or us-gov-2                                                                                                                                                                      |
| falcon_api.cid           | (optional) CrowdStrike Falcon CID API override; Required for us-gov-2                                                                                                                                                                                           |

#### Node Configuration Settings
| Spec                                | Description                                                                                                                                                                               |
| :---------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| installNamespace                    | (optional) Override the default namespace of falcon-system                                                                                                                                |
| node.tolerations                    | (optional) See https://kubernetes.io/docs/concepts/scheduling-eviction/taint-and-toleration/ for examples on configuring tolerations                                                      |
| node.nodeAffinity                   | (optional) See https://kubernetes.io/docs/concepts/scheduling-eviction/assign-pod-node/ for examples on configuring nodeAffinity                                                          |
| node.image                          | (optional) Location of the Falcon Sensor Image. Use this field only when pulling from non-CrowdStrike registries (e.g., when you mirror the original image to your own image repository). For CrowdStrike registries, use `node.version` instead. |
| node.imagePullPolicy                | (optional) Override the default Falcon Container image pull policy of Always                                                                                                              |
| node.imagePullSecrets               | (optional) list of references to secrets to use for pulling image from image_override location.                                                                                           |
| node.terminationGracePeriod         | (optional) Kills pod after a specified amount of time (in seconds). Default is 60 seconds.                                                                                                |
| node.serviceAccount.annotations     | (optional) Annotations that should be added to the Service Account (e.g. for IAM role association)                                                                                        |
| node.backend                        | **(Deprecated)** This field is ignored. It may be removed in a future sensor release.                                                    |
| node.disableCleanup                 | (optional) Cleans up `/opt/CrowdStrike` on the nodes by deleting the files and directory.                                                                                                 |
| node.resources.limits.cpu           | (optional) CPU limit for the sensor DaemonSet. Minimum: `250m`.                                                                                                                           |
| node.resources.limits.memory        | (optional) Memory limit for the sensor DaemonSet. Minimum: `500Mi`.                                                                                                                       |
| node.resources.limits.ephemeral-storage | (optional) Ephemeral storage limit for the sensor DaemonSet.                                                                                                                          |
| node.resources.requests.cpu         | (optional) CPU request for the sensor DaemonSet. Minimum: `250m`.                                                                                                                         |
| node.resources.requests.memory      | (optional) Memory request for the sensor DaemonSet. Minimum: `500Mi`.                                                                                                                     |
| node.resources.requests.ephemeral-storage | (optional) Ephemeral storage request for the sensor DaemonSet.                                                                                                                      |
| node.clusterName                    | (optional) When running on an unmanaged K8S cluster, set a cluster name. When running on managed K8S (e.g. EKS, GKE, AKS), cluster name is resolved cloud-side                            |
| node.version                        | (optional) Enforce particular Falcon Sensor version to be installed (example: "6.35", "6.35.0-13207"). Use this field when pulling from CrowdStrike registries (when using Falcon API credentials). For non-CrowdStrike registries, use `node.image` instead. |
| node.gke.autopilot                  | (optional) Enable GKE Autopilot support for FalconNodeSensor.                                                                                                                             |
| node.gke.deployAllowListVersion     | (optional) WorkloadAllowlist version for the sensor daemonset when using GKE AutoPilot. (example: "v1.0.3" for crowdstrike-falconsensor-deploy-allowlist-v1.0.3)  |
| node.gke.cleanupAllowListVersion    | (optional) WorkloadAllowlist version for the cleanup daemonset when using GKE AutoPilot (example: "v1.0.2" for crowdstrike-falconsensor-cleanup-allowlist-v1.0.2)  |

> [!NOTE]
> **Resource limits and kernel mode:** Configuring resource limits (`node.resources.*`) is not recommended if the sensor is running in kernel mode. To check which mode the sensor is using, run `ps aux | grep falcon` on a node: `falcon-sensor` indicates kernel mode, `falcon-sensor-bpf` indicates eBPF mode.

> [!IMPORTANT]
> node.tolerations will be appended to the existing tolerations for the daemonset due to GKE Autopilot allowing users to manage Tolerations directly in the console. See documentation here: https://cloud.google.com/kubernetes-engine/docs/how-to/workload-separation. Removing Tolerations from an existing daemonset requires a redeploy of the FalconNodeSensor manifest.

#### Falcon Sensor Settings
| Spec                      | Description                                                                                                                                                                                                                  |
|:--------------------------|:-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| falcon.cid                | (optional) CrowdStrike Falcon CID override;<br> [Falcon API credentials](#falcon-api-settings) or [Falcon Secret with credentials](#falcon-secret-settings) are required if this field is not set;<br> Required for us-gov-2 |
| falcon.apd                | (optional) Disable the Falcon Sensor's use of a proxy.                                                                                                                                                                       |
| falcon.aph                | (optional)  The application proxy host to use for Falcon sensor proxy configuration.                                                                                                                                         |
| falcon.app                | (optional)  The application proxy port to use for Falcon sensor proxy configuration.                                                                                                                                         |
| falcon.billing            | (optional)  Utilize default or Pay-As-You-Go billing.                                                                                                                                                                        |
| falcon.provisioning_token | **No longer supported;** set `falcon-provisioning-token` in the [`falconSecret` Secret](#falcon-secret-settings) instead. |
| falcon.tags               | (optional)  Sensor grouping tags are optional, user-defined identifiers that can used to group and filter hosts. Allowed characters: all alphanumerics, '/', '-', and '_'.                                                   |
| falcon.trace              | (optional)  Set sensor trace level.                                                                                                                                                                                          |
| falcon.cloud              | (optional)  CrowdStrike cloud region to specify where the CID resides (`us-1`, `us-2`, `us-3`, `eu-1`, `us-gov-1`, `us-gov-2`)<br><br>**NOTE:** This option is supported by Falcon sensor version 7.28 and above                      |

#### Falcon Internal Settings
| Spec                                         | Description                                                                                                                                |
|:-------------------------------------------- |:-------------------------------------------------------------------------------------------------------------------------------------------|
| internal.crowdstrikeRegistryRepoOverride     | (optional) Specify a custom repository path within registry.crowdstrike.com for the sensor image when using Falcon API credentials.        |

#### Falcon Secret Settings
| Spec                    | Description                                                                                                                                  |
|:------------------------|:---------------------------------------------------------------------------------------------------------------------------------------------|
| falconSecret.enabled    | Read the Falcon credentials from a Secret that you create; Default: `false`                                                                  |
| falconSecret.secretName | Required if `enabled: true`; name of the Secret in `installNamespace`<br><br> Secret name must be `"falcon-node-sensor-secret"` if deploying on a GKE Autopilot cluster. |
| falconSecret.namespace  | **Deprecated.** The Secret is always read from `installNamespace`, so leave this unset. If it is set, it must equal `installNamespace`.     |

The Secret holds the Falcon credentials. You create it and own it: the operator reads it, passes the values to the Falcon pods through
`secretKeyRef` environment variables, and never copies them into the custom resource, a ConfigMap or a Secret it manages.

> [!IMPORTANT]
> The Secret must be in the `installNamespace` of this resource, because a pod can only read Secrets in its own namespace.
> Create the namespace and the Secret **before** you create the resource. The operator does not create or modify the Secret.
>
> If you create the namespace yourself, it, and your Secret in it, are kept when you delete the resource. A namespace the operator
> creates is deleted with the resource.

##### Secret Keys
| Secret Key | Description |
|:-----------|:------------|
| falcon-client-id | Falcon API client ID. Required when the operator needs the Falcon API: to look up the CID, find the image, or get the registry pull token. |
| falcon-client-secret | Falcon API client secret. Required together with `falcon-client-id`. |
| falcon-cid | (optional) CID override; the CID is looked up with the Falcon API when this and `falcon.cid` are not set. |
| falcon-provisioning-token | (optional) Installation token for CIDs with restricted AID provisioning enabled. Read by the sensor pods; no default. |

Example of creating the namespace and the Secret:
```bash
kubectl create namespace falcon-system
kubectl create secret generic falcon-credentials -n falcon-system \
  --from-literal=falcon-client-id=$FALCON_CLIENT_ID \
  --from-literal=falcon-client-secret=$FALCON_CLIENT_SECRET \
  --from-literal=falcon-cid=$FALCON_CID \
  --from-literal=falcon-provisioning-token=$FALCON_PROVISIONING_TOKEN
```

If the Secret or a required key is missing, the resource reports it in its status (reason `FalconSecretNotFound` or `FalconSecretInvalid`,
naming the Secret and the key) and does not create or change any workload. It continues as soon as the Secret is created or fixed.

##### Rotating the credentials
The operator watches the metadata of Secrets in the cluster and reconciles a resource when the Secret it names is written. It records
the Secret's `resourceVersion` in the pod template annotation `falcon.crowdstrike.com/falcon-secret-version`, so the pods restart and pick
up the new values.

> [!NOTE]
> Any write to the Secret changes its `resourceVersion`, including a label or annotation change, and restarts the pods.

##### Upgrading from an earlier release
Earlier releases accepted the Falcon credentials in the resource itself, and a `falconSecret.namespace` outside `installNamespace`.
Neither is supported any more:

- A resource that still sets `falcon_api.client_id`, `falcon_api.client_secret` or `falcon.provisioning_token` stops reconciling after the
  upgrade. Its status shows the reason `UnsupportedField` and a Warning event lists each field. Running sensors keep running.
  Remove the fields and create the Secret in `installNamespace`, then the resource continues by itself.
- If your `falconSecret` is in another namespace, create a Secret with the same name in `installNamespace` and remove `falconSecret.namespace`.
- Existing workloads are updated in place and their pods restart once, to read the credentials from the Secret.

#### Advanced Settings
The following settings provide an alternative means to select which version of Falcon sensor is deployed. Their use is not recommended. Instead, an explicit SHA256 hash should be configured using the `node.image` property above.

See `docs/ADVANCED.md` for more details.

| Spec | Default Value | Description |
| :- | :- | :- |
| node.advanced.autoUpdate | `off` | Automatically updates a deployed Falcon sensor as new versions are released. This has no effect if a specific image or version has been requested. Valid settings are:<ul><li>`force` -- Reconciles the resource after every check for a new version</li><li>`normal` -- Reconciles the resource whenever a new version is detected</li><li>`off` -- No automatic updates</li></ul>
| node.advanced.updatePolicy | _none_ | If set, applies the named Linux sensor update policy, configured in Falcon UI, to select which version of Falcon sensor to install. The policy must be enabled and must match the CPU architecture of the cluster (AMD64 or ARM64). |

> [!NOTE]
> DaemonSet deployments of sensor versions 7.33 and earlier of the Falcon sensor for Linux are blocked from updates and
> uninstallation if their sensor update policy has the **Uninstall and maintenance protection** setting enabled. Before
> upgrading or uninstalling these versions of the sensor, move the sensors to a new sensor update policy with this
> policy setting turned off. For more info, see [Sensor update and uninstallation for DaemonSet sensor versions 7.33
> and lower](https://falcon.crowdstrike.com/documentation/anchor/sc632f2e).

##### Automatic Update Frequency
The operator checks for new releases of Falcon sensor once every 24 hours by default. This can be adjusted by setting the `--sensor-auto-update-interval` command-line flag to any value acceptable by [Golang's ParseDuration](https://pkg.go.dev/time#ParseDuration) function. However, it is strongly recommended that this be left at the default, as each cycle involves queries to the Falcon API and too many could result in throttling.

> [!IMPORTANT]
> All arguments are optional, but successful deployment requires either **a `falconSecret` Secret with the client ID and secret, or the Falcon cid and image**. When deploying using the CrowdStrike Falcon API, the container image and CID will be fetched from CrowdStrike Falcon API. While in the latter case, the CID and image location is explicitly specified by the user.

### Auto Proxy Configuration

The operator will automatically configure the sensor's proxy configuration when the cluster proxy is configured on OpenShift via OLM. See the following documentation for more information:
* [Configuring cluster-wide proxy](https://docs.openshift.com/container-platform/latest/networking/enable-cluster-wide-proxy.html)
* [Overriding proxy settings of an Operator](https://docs.openshift.com/container-platform/4.13/operators/admin/olm-configuring-proxy-support.html#olm-overriding-proxy-settings_olm-configuring-proxy-support)

When not running on OpenShift, adding the proxy configuration via environment variables will also configure the sensor's proxy information.
```yaml
- args:
  - --leader-elect
  command:
  - /manager
  env:
  - name: OPERATOR_NAME
    value: falcon-operator
  - name: HTTP_PROXY
    value: http://proxy.example.com:8080
  - name: HTTPS_PROXY
    value: http://proxy.example.com:8080
  image: quay.io/crowdstrike/falcon-operator:latest
```
These settings can be overridden by configuring the [sensor's proxy settings](#falcon-sensor-settings) which will only change the sensor's proxy settings **not** the operator's proxy settings.

>[!IMPORTANT]
> 1. If using the CrowdStrike API with the **client ID and client secret** (the `falcon-client-id` and `falcon-client-secret` keys of your `falconSecret` Secret), the operator must be able to reach the CrowdStrike API through the proxy via the Kubernetes cluster networking configuration.
>    If the proxy is not configured correctly, the operator will not be able to authenticate with the CrowdStrike API and will not be able to create the sensor.
> 2. If the CrowdStrike API is not used, configure the [sensor's proxy settings](#falcon-sensor-settings).
> 3. Ensure that the host node can reach the CrowdStrike Falcon Cloud through the proxy.


### Image Registry considerations

#### Image selection order

The operator chooses the FalconNodeSensor image in the following order:

1. **`node.image`**: if set, this image is always used.
2. **CrowdStrike API lookup**: if Falcon API credentials are configured, the operator uses the CrowdStrike API to find the image for `node.version` (or the latest image if no version is set).
3. **Operator bundled image**: if no Falcon API credentials are configured, the operator uses the image referenced by the `RELATED_IMAGE_NODE_SENSOR` environment variable. Only the OpenShift certified operator installed through OLM sets this variable.
4. If none of the above apply, the operator reports an error and does not deploy FalconNodeSensor.

Falcon API credentials are considered configured when `falconSecret.enabled` is `true`. They are read from the `falconSecret` Secret in `installNamespace`; `falcon_api.client_id` and `falcon_api.client_secret` are no longer supported.

> [!NOTE]
> When Falcon API credentials are configured, the operator bundled image is never used, even if the CrowdStrike API lookup fails. In disconnected or `oc mirror` environments where the operator cannot pull the image returned by the CrowdStrike API, set `node.image` to your mirrored image.

When the operator bundled image is used, the operator does not call the CrowdStrike API, so you must also set `falcon.cid`.

### Install Steps
With Falcon Operator installed, run the following command to install the FalconNodeSensor CR:
```sh
kubectl create -f https://raw.githubusercontent.com/crowdstrike/falcon-operator/main/config/samples/falcon_v1alpha1_falconnodesensor.yaml --edit=true
```
The above command uses an example `yaml` file from the Falcon Operator GitHub repository that allows you to easily configure the FalconNodeSensor CR using the Falcon API method.

### Uninstall Steps
To uninstall the FalconNodeSensor CR, simply remove the FalconNodeSensor resource. The operator will uninstall the Falcon Sensor from the cluster.

```sh
kubectl delete falconnodesensors --all
```

### Sensor upgrades

To upgrade the sensor version:

- **For CrowdStrike registries** (when using Falcon API credentials): Add and/or update the `version` field in the FalconNodeSensor resource and apply the change.
- **For non-CrowdStrike registries**: Add and/or update the `image` field in the FalconNodeSensor resource and apply the change.

The operator will detect the change and perform the upgrade by restarting the daemonset pods one by one.

> [!NOTE]
> DaemonSet deployments of sensor versions 7.33 and earlier of the Falcon sensor for Linux are blocked from updates and
> uninstallation if their sensor update policy has the **Uninstall and maintenance protection** setting enabled. Before
> upgrading or uninstalling these versions of the sensor, move the sensors to a new sensor update policy with this
> policy setting turned off. For more info, see [Sensor update and uninstallation for DaemonSet sensor versions 7.33
> and lower](https://falcon.crowdstrike.com/documentation/anchor/sc632f2e).

### Troubleshooting

- To see the FalconNodeSensor resource on the cluster which includes the operator and sensor versions:
  ```sh
  kubectl get falconnodesensors -A
  ```

- To verify the existence of the daemonset object:
  ```sh
  kubectl get daemonsets.apps -n mynamespace
  ```
  where `mynamespace` is the installed namespace of FalconNodeSensor.

- To verify the existence of the sensor objects:
  ```sh
  kubectl get pods -n mynamespace
  ```
  where `mynamespace` is the installed namespace of FalconNodeSensor.

- To review the logs of Falcon Operator:
  ```sh
  kubectl -n falcon-operator logs -f deploy/falcon-operator-controller-manager -c manager
  ```

- To review the currently deployed version of the operator:
  ```sh
  kubectl get falconnodesensors -A -o=jsonpath='{.items[].status.version}'
  ```

- There are some instances where you may see Pods crashlooping when uninstalling the node sensor. An example from the operator logs:
  ```
  2025-06-10T15:43:00Z    INFO    /opt/CrowdStrike may have not been removed on node colima-arm64 due to the cleanup pod crashlooping. See the troubleshooting section of the node sensor documentation for more information.    {"controller": "falconnodesensor", "controllerGroup": ││  "falcon.crowdstrike.com", "controllerKind": "FalconNodeSensor", "FalconNodeSensor": {"name":"falcon-node-sensor"}, "namespace": "", "name": "falcon-node-sensor", "reconcileID": "b19a4bb0-bfb7-4ac0-99b4-15f93713fc04", "DaemonSet": {"name":"falcon-node-sensor"}}
  ```
  In the event of an incomplete uninstallation, manually remove the /opt/CrowdStrike directory on affected nodes identified in the logs to prevent these potential issues:
  1. The /opt/CrowdStrike directory will consume unnecessary disk space
  2. Subsequent sensor reinstallations will reuse the previous Agent ID (AID) found in /opt/CrowdStrike/falconstore
