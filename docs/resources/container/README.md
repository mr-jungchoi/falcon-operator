# Falcon Container Sensor

## About Falcon Container Sensor
The Falcon Container sensor for Linux extends runtime security to container workloads in Kubernetes clusters that don’t allow you to deploy the kernel-based Falcon sensor for Linux. The Falcon Container sensor runs as an unprivileged container in user space with no code running in the kernel of the worker node OS. This allows it to secure Kubernetes pods in clusters where it isn’t possible to deploy the kernel-based Falcon sensor for Linux on the worker node, as with AWS Fargate where organizations don’t have access to the kernel and where privileged containers are disallowed. The Falcon Container sensor can also secure container workloads on clusters where worker node security is managed separately.

### Core Features
 - **Leverage market-leading protection technologies:** Machine learning (ML), artificial intelligence (AI), indicators of attack (IOAs) and custom hash blocking automatically defend against malware and sophisticated threats targeting containers.
 - **Stop malicious behavior:** Behavioral profiling enables you to block activities that violate policy with zero impact to legitimate container operation.
 - **Investigate container incidents faster:** Easily investigate incidents when detections are associated with the specific container and not bundled with host events.
 - **See everything:** Capture container start, stop, image, runtime information and all events generated inside each and every container.
 - **Deploy seamlessly with Kubernetes:** Deploy easily at scale by including it as part of a Kubernetes cluster.
 - **Improve container orchestration:** Capture Kubernetes namespace, pod metadata, process, file and network events.

Learn more at [product pages](https://www.crowdstrike.com/products/cloud-security/falcon-cloud-workload-protection/container-security/).


## About FalconContainer Custom Resource
Falcon Operator introduces FalconContainer Custom Resource to the cluster. The resource is meant to be singleton and it will install, configure and uninstall Falcon Container Sensor on the cluster.

> [!IMPORTANT]
> To start the Falcon Container installation please push the following FalconContainer resource to your cluster. You will need to provide CrowdStrike API Keys and CrowdStrike cloud region for the installation. It is recommended to establish new API credentials for the installation at https://falcon.crowdstrike.com/support/api-clients-and-keys, minimal required permissions are:
> * Falcon Images Download: **Read**
> * Sensor Download: **Read**

No other permissions shall be granted to the new API key pair.

```yaml
apiVersion: falcon.crowdstrike.com/v1alpha1
kind: FalconContainer
metadata:
  name: falcon-sidecar-sensor
spec:
  falcon:
    tags:
      - test-cluster
      - dev
  falconSecret:
    enabled: true
    secretName: falcon-credentials
  falcon_api:
    cloud_region: autodiscover
  registry:
    type: crowdstrike
```

### Version Support Matrix

| Operator Version | Sensor Version | Notes                                              |
|------------------|----------------|----------------------------------------------------|
| v1.15.0          | >= 7.37        | —                                                  |
| v1.14.0          | >= 7.37        | —                                                  |
| v1.13.0          | >= 7.37        | Added AI-DR support.                               |
| v1.12.1          | >= 7.33        | —                                                  |
| v1.11.0          | >= 7.33        | —                                                  |
| v1.10.0          | >= 7.33        | Added unified falcon-container image path support. |
| v1.9.0           | <= 7.32        | —                                                  |

### FalconContainer Reference Manual

#### Falcon API Settings
| Spec                     | Description                                                                                                                                                                                                                    |
|:-------------------------|:-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| falcon_api.client_id     | **No longer supported;** set `falcon-client-id` in the [`falconSecret` Secret](#falcon-secret-settings) instead. |
| falcon_api.client_secret | **No longer supported;** set `falcon-client-secret` in the [`falconSecret` Secret](#falcon-secret-settings) instead. |
| falcon_api.cloud_region  | (optional CrowdStrike cloud region (allowed values: autodiscover, us-1, us-2, us-3, eu-1, us-gov-1, us-gov-2);<br> Falcon API credentials or [Falcon Secret with credentials](#falcon-secret-settings) are required if `cloud_region: autodiscover`;<br> `autodiscover` cannot be used for us-gov-1 or us-gov-2 |
| falcon_api.cid           | (optional) CrowdStrike Falcon CID API override; Required for us-gov-2                                                                                                                                                                                 |

#### Sidecar Injection Configuration Settings
| Spec                                      | Description                                                                                                                                                                                                             |
|:------------------------------------------|:------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| installNamespace                          | (optional) Override the default namespace of falcon-system                                                                                                                                                              |
| image                                     | (optional) Leverage a Falcon Container Sensor image that is not managed by the operator; typically used with custom repositories; overrides all registry settings; might require injector.imagePullSecretName to be set |
| version                                   | (optional) Enforce particular Falcon Container version to be installed (example: "6.31", "6.31.0", "6.31.0-1409")                                                                                                       |
| nodeAffinity                              | (optional) See https://kubernetes.io/docs/concepts/scheduling-eviction/assign-pod-node/ for examples on configuring nodeAffinity. AMD64 and ARM64 architectures are supported by default.                               |
| registry.type                             | Registry to mirror Falcon Container (allowed values: acr, ecr, crowdstrike, gcr, openshift)                                                                                                                             |
| registry.tls.insecure_skip_verify         | (optional) Skip TLS check when pushing Falcon Container to target registry (only for demoing purposes on self-signed openshift clusters)                                                                                |
| registry.tls.caCertificate                | (optional) A string containing an optionally base64-encoded Certificate Authority Chain for self-signed TLS Registry Certificates                                                                                       |
| registry.tls.caCertificateConfigMap       | (optional) The name of a ConfigMap containing CA Certificate Authority Chains under keys ending in ".tls"  for self-signed TLS Registry Certificates (ignored when registry.tls.caCertificate is set)                   |
| registry.acr_name                         | (optional) Name of ACR for the Falcon Container push. Only applicable to Azure cloud. (`registry.type="acr"`)                                                                                                           |
| injector.serviceAccount.annotations       | (optional) Annotations that should be added to the Service Account (e.g. for IAM role association)                                                                                                                      |
| injector.listenPort                       | (optional) Override the default Injector Listen Port of 4433                                                                                                                                                            |
| injector.replicas                         | (optional) Override the default Injector Replica count of 2                                                                                                                                                             |
| injector.tls.validity                     | (optional) Override the default Injector CA validity of 3650 days                                                                                                                                                       |
| injector.imagePullPolicy                  | (optional) Override the default Falcon Container image pull policy of Always                                                                                                                                            |
| injector.imagePullSecret                  | (optional) Provide a secret containing an alternative pull token for the Falcon Container image                                                                                                                         |
| injector.logVolume                        | (optional) Provide a volume for Falcon Container logs                                                                                                                                                                   |
| injector.resources                        | (optional) Provide a set of kubernetes resource requirements for the Falcon Injector                                                                                                                                    |
| injector.sensorResources                  | (optional) Provide a set of kubernetes resource requirements for the Falcon Container Sensor container                                                                                                                  |
| injector.additionalEnvironmentVariables   | (optional) Provide additional environment variables for Falcon Container Setting `FALCONCTL_OPT_PROVISIONING_TOKEN` here is ignored and a Warning event is emitted: set `falcon-provisioning-token` in the [`falconSecret` Secret](#falcon-secret-settings) instead. |
| injector.disableDefaultNamespaceInjection | (optional) If set to true, disables default Falcon Container injection at the namespace scope; namespaces requiring injection will need to be labeled as specified below                                                |
| injector.disableDefaultPodInjection       | (optional) If set to true, disables default Falcon Container injection at the pod scope; pods requiring injection will need to be annotated as specified below                                                          |
| injector.alternateMountPath               | (optional) Enable volume mounts at /falcon instead of /tmp for NVCF environment                                                                                                                                         |

#### Falcon Sensor Settings
| Spec                      | Description                                                                                                                                                                                        |
|:--------------------------|:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| falcon.cid                | (optional) CrowdStrike Falcon CID override;<br> [Falcon API credentials](#falcon-api-settings) or [Falcon Secret with credentials](#falcon-secret-settings) are required if this field is not set;<br> Required for us-gov-2 |
| falcon.apd                | (optional) Configure Falcon Sensor to leverage a proxy host                                                                                                                                        |
| falcon.aph                | (optional) Configure the host Falcon Sensor should leverage for proxying                                                                                                                           |
| falcon.app                | (optional) Configure the port Falcon Sensor should leverage for proxying                                                                                                                           |
| falcon.billing            | (optional) Configure Pay-as-You-Go (metered) billing rather than default billing                                                                                                                   |
| falcon.provisioning_token | **No longer supported;** set `falcon-provisioning-token` in the [`falconSecret` Secret](#falcon-secret-settings) instead. |
| falcon.tags               | (optional) Configure Falcon Sensor Grouping Tags; comma-delimited                                                                                                                                  |
| falcon.trace              | (optional) Configure Falcon Sensor Trace Logging Level (none, err, warn, info, debug)                                                                                                              |

#### Falcon Secret Settings
| Spec                    | Description                                                                                                                                  |
|:------------------------|:---------------------------------------------------------------------------------------------------------------------------------------------|
| falconSecret.enabled    | Read the Falcon credentials from a Secret that you create; Default: `false`                                                                  |
| falconSecret.secretName | Required if `enabled: true`; name of the Secret in `installNamespace`                                                                        |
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

#### AITap
AITap requires configuration of the AI-DR Collector, and enabling AITap for namespaces and/or pods. The
following guide explains the different options for enabling AITap for your AI workloads.

> [!NOTE]
> AITap is only active for pods where the Falcon Container sensor is injected. Namespaces or pods not configured
> for container sensor injection will not have AITap enabled regardless of the AITap configuration.

| Parameter                                | Description                                                                                                                                                  | Default                               |
|:-----------------------------------------|:-------------------------------------------------------------------------------------------------------------------------------------------------------------|:--------------------------------------|
| `injector.aitap.namespaces`              | A list of namespaces where AITap should be enabled.                                                                                                          | None                                  |
| `injector.aitap.allNamespaces`           | Enable AITap in all namespaces. Reserved system namespaces are automatically excluded.                                                                       | `false`                               |
| `injector.aitap.aidrCollectorBaseApiUrl` | AI-DR Collector Base API URL for the Application Collector                                                                                                   | None       (Required to enable AITap) |
| `injector.aitap.aidrCollectorApiToken`   | **No longer supported;** create the AI-DR Secret yourself and set `useExistingSecret` with `aidrSecretName` instead.                                         | None                                  |
| `injector.aitap.aidrSecretName`          | Name of the AI-DR Secret that you create in each AITap namespace                                                                                             | `falcon-aitap-aidr-secret`            |
| `injector.aitap.useExistingSecret`       | Required to use AITap with `namespaces` or `allNamespaces`. The operator reads the AI-DR token from a Secret that you create; it does not create or copy it. | `false`                               |

##### Creating the AI-DR Secret
You create the AI-DR collector Secret yourself, in **every** namespace where AITap is enabled, with the
`.collector-aidr-token` data key and your AI-DR collector token as the value. The operator never creates, copies or
updates it, and it does not appear in the FalconContainer resource.

Example AI-DR secret:
```yaml
apiVersion: v1
kind: Secret
metadata:
  name: <YOUR_AIDR_SECRET_NAME>
  namespace: ai-services
type: Opaque
stringData:
  .collector-aidr-token: "<YOUR_COLLECTOR_API_TOKEN>"
```

Or with `kubectl`:
```bash
kubectl create secret generic <YOUR_AIDR_SECRET_NAME> -n ai-services \
  --from-literal=.collector-aidr-token=<YOUR_COLLECTOR_API_TOKEN>
```

In your FalconContainer custom resource manifest, your `injector.aitap.aidrSecretName` must match the name of the secret you created.

FalconContainer AITap Values:
```yaml
injector:
  aitap:
    useExistingSecret: true
    aidrSecretName: <YOUR_AIDR_SECRET_NAME>
    aidrCollectorBaseApiUrl: "<YOUR_COLLECTOR_API_BASE_URL>"
```

The operator checks that the Secret exists in each AITap namespace and, for a namespace that does not have it, emits a Warning
event naming the namespace. It reads only the Secret's metadata for this.

> [!NOTE]
> **Rotating the AI-DR token.** Pods that the injector has already modified read the Secret when they start. The operator does
> not restart your application pods, so a new token takes effect as those pods restart, for example on their next rollout.
> Restart them yourself to apply it sooner.

> [!NOTE]
> **Upgrading.** Earlier releases created the AI-DR Secret from `aidrCollectorApiToken`. That field is no longer supported, and a
> resource that still sets it stops reconciling until you remove it. The Secrets the operator created earlier are left in your
> namespaces; they are not deleted. Set `useExistingSecret: true` with their name to keep using them, or replace them with your own.

##### Enabling AITap
AITap can be enabled for specific pods, specific namespaces, or in all namespaces.
You can control this behavior with the following options.

**Option 1: Specific Pods**

If you prefer to have granular control of AITap, you can enable AITap for specific pods only.
To enable AITap for specific pods, you must annotate the pod with `sensor.falcon-system.crowdstrike.com/enable-aitap-events: "true"`.
You must also set `useExistingSecret: true` and `aidrSecretName: <YOUR_AIDR_SECRET_NAME>`,
and create your own AI-DR secret in each applicable namespace.

Deployment manifest example with annotations:
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ai-application
  namespace: production
spec:
  replicas: 3
  selector:
    matchLabels:
      app: my-application
  template:
    metadata:
      labels:
        app: my-application
      annotations:
        sensor.falcon-system.crowdstrike.com/enable-aitap-events: "true"
```

FalconContainer AITap Values:
```yaml
injector:
  aitap:
    useExistingSecret: true
    aidrSecretName: "<YOUR_AIDR_SECRET_NAME>"
    aidrCollectorBaseApiUrl: "<YOUR_COLLECTOR_API_BASE_URL>"
```

With `injector.aitap.allNamespaces: false` and `injector.aitap.namespaces` not configured:
- Falcon Container sensor does not enable AITap for any namespaces by default.
- Operator does NOT create AI-DR secrets in any namespace.
- You must create your own AI-DR secret with the `aidrSecretName` in each target namespace.

**Option 2: Specific Namespaces**
To enable AITap for specific namespaces only, use the `injector.aitap.namespaces` option.

```yaml
injector:
  aitap:
    namespaces:
      - namespace-1
      - namespace-2
      - namespace-3
    useExistingSecret: true
    aidrSecretName: falcon-aitap-aidr-secret
    aidrCollectorBaseApiUrl: "<YOUR_COLLECTOR_API_BASE_URL>"
```

Once the FalconContainer custom resource is deployed, any new namespaces you want AITap enabled for must be added to
the list of `injector.aitap.namespaces` and the changes applied to your custom resource.

> [!NOTE]
> Make sure all namespaces in `injector.aitap.namespaces` already exist at the time of your FalconContainer deployment.

**Option 3: Combination of Namespaces and Pods**

You can use a combination of `namespaces` and the `sensor.falcon-system.crowdstrike.com/enable-aitap-events: "true"` pod annotation to enabled AITap for specific namespaces, and individual pods not included in the list of namespaces.

```yaml
injector:
  aitap:
    namespaces: # namespace-3 has a pod with `enable-aitap-events` annotation
      - namespace-1
      - namespace-2
    # the aidrSecretName must match the existing AI-DR secret in namespace-3.
    aidrSecretName: "<YOUR_AIDR_SECRET_NAME>"
    useExistingSecret: true
    aidrSecretName: falcon-aitap-aidr-secret
    aidrCollectorBaseApiUrl: "<YOUR_COLLECTOR_API_BASE_URL>"
```

You must manage your own AI-DR secret with the same name as `aidrSecretName` in any namespace not included in the list of `namespaces`, which in this example would be 'namespace-3'.

**Option 4: Enable AITap for your entire cluster**
To enable AITap for all namespaces, use the `allNamespaces: true` option.

```yaml
injector:
  aitap:
    allNamespaces: true
    useExistingSecret: true
    aidrSecretName: falcon-aitap-aidr-secret
    aidrCollectorBaseApiUrl: "<YOUR_COLLECTOR_API_BASE_URL>"
```

AITap will be enabled in:
- All other namespaces **except** reserved system namespaces

The following namespaces are automatically excluded:
- `kube-system`, `kube-public`, `kube-node-lease`
- `falcon-system`, `falcon-kac`, `falcon-iar`
- The deployment namespace

Once the FalconContainer custom resource is deployed, AITap will not instantly be enabled for new namespaces
created after the initial deployment.

#### Advanced Settings
The following settings provide an alternative means to select which version of Falcon sensor is deployed. Their use is not recommended. Instead, an explicit SHA256 hash should be configured using the `image` property above.

See `docs/ADVANCED.md` for more details.

| Spec | Default Value | Description |
| :- | :- | :- |
| advanced.autoUpdate | `off` | Automatically updates a deployed Falcon sensor as new versions are released. This has no effect if a specific image or version has been requested. Valid settings are:<ul><li>`force` -- Reconciles the resource after every check for a new version</li><li>`normal` -- Reconciles the resource whenever a new version is detected</li><li>`off` -- No automatic updates</li></ul>
| advanced.updatePolicy | _none_ | If set, applies the named Linux sensor update policy, configured in Falcon UI, to select which version of Falcon sensor to install. The policy must be enabled and must match the CPU architecture of the cluster (AMD64 or ARM64). |

> [!NOTE]
> Falcon Container sensor for Linux does not support the **Uninstall and maintenance protection** policy setting and
> automatically ignores it.

##### Automatic Update Frequency
The operator checks for new releases of Falcon sensor once every 24 hours by default. This can be adjusted by setting the `--sensor-auto-update-interval` command-line flag to any value acceptable by [Golang's ParseDuration](https://pkg.go.dev/time#ParseDuration) function. However, it is strongly recommended that this be left at the default, as each cycle involves queries to the Falcon API and too many could result in throttling.

#### Status Conditions
| Status                              | Description                                                                                                                               |
| :---------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------- |
| conditions.["NamespaceReady"]                    | Displays the most recent reconciliation operation for the Namespace used by the Falcon Container Sensor (Created, Updated, Deleted)                                  |
| conditions.["ImageReady"]                        | Informs about readiness of Falcon Container image. Custom message refers to image URI that will be used during the deployment (Pushed, Discovered)                   |
| conditions.["ImageStreamReady"]                  | Displays the most recent successful reconciliation operation for the image stream used by the falcon container in openshift environments (created, updated, deleted) |
| conditions.["ServiceAccountReady"]               | Displays the most recent successful reconciliation operation for the service account used by the falcon container (created, updated, deleted)                                   |
| conditions.["ClusterRoleReady"]                  | Displays the most recent successful reconciliation operation for the cluster role used by the falcon container sensor (created, updated, deleted)                               |
| conditions.["ClusterRoleBindingReady"]           | Displays the most recent successful reconciliation operation for the cluster role binding used by the falcon container sensor (created, updated, deleted)                       |
| conditions.["SecretReady"]                       | Displays the most recent successful reconciliation operation for the secrets used by the falcon container sensor (created, updated, deleted)                                    |
| conditions.["ConfigMapReady"]                    | Displays the most recent successful reconciliation operation for the config map used by the falcon container sensor (created, updated, deleted)                                 |
| conditions.["DeploymentReady"]                   | Displays the most recent successful reconciliation operation for the deployment used by the falcon container sensor injector (created, updated, deleted)                        |
| conditions.["ServiceReady"]                      | Displays the most recent successful reconciliation operation for the service used by the falcon container sensor injector (created, updated, deleted)                           |
| conditions.["MutatingWebhookConfigurationReady"] | Displays the most recent successful reconciliation operation for the mutating webhook configuration used by the falcon container sensor injector (created, updated, deleted)    |

> [!IMPORTANT]
> All arguments are optional, but successful deployment requires either **a `falconSecret` Secret with the client ID and secret, or the Falcon cid and image**. When deploying using the CrowdStrike Falcon API, the container image and CID will be fetched from CrowdStrike Falcon API. While in the latter case, the CID and image location is explicitly specified by the user.

### Enabling and Disabling Falcon Container injection

By default, all pods in all namespaces outside of `kube-system` and `kube-public` will be subject to Falcon Container injection.

To disable sensor injection for all pods in one namespace, add a label to the namespace:
```yaml
sensor.falcon-system.crowdstrike.com/injection=disabled
```

If `injector.disableDefaultNamespaceInjection` is set to `true`, then sensor injection will be disabled in all namespaces by default. To enable injection for all pods in one namespace with default namespace injection set to `true`, add a label to the namespace:
```yaml
sensor.falcon-system.crowdstrike.com/injection=enabled
```

To disable sensor injection for one pod, add an annotation to the pod spec:
```yaml
sensor.falcon-system.crowdstrike.com/injection=disabled
```

If `injector.disableDefaultPodInjection` is set to `true`, then sensor injection will be disabled for all pods by default. To enable injection for one pod in a namespace subject to injection, add an annotation to the pod spec:
```yaml
sensor.falcon-system.crowdstrike.com/injection=enabled
```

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

Falcon Container Image is distributed by CrowdStrike through CrowdStrike Falcon registry. Operator supports two modes of deployment:

#### (Option 1) Use CrowdStrike registry directly

Does not require any advanced set-ups. Users are advised to use the following excerpt in theirs FalconContainer custom resource definition.

```yaml
registry:
  type: crowdstrike
```

Falcon Container product will then be installed directly from CrowdStrike registry. Any new deployment to the cluster may contact CrowdStrike registry for the image download. The `falcon-crowdstrike-pull-secret imagePullSecret` is created in all the namespaces targeted for injection.

#### (Option 2) Let operator mirror Falcon Container image to your local registry

Requires advanced set-up to grant the operator push access to your local registry. The operator will then mirror Falcon Container image from CrowdStrike registry to your local registry of choice.
Supported registries are: acr, ecr, gcr, and openshift. Each registry type requires advanced set-up enable image push.

Consult specific deployment guides to learn about the steps needed for image mirroring.

 - [Deployment Guide for AKS/ACR](../../deployment/azure/README.md)
 - [Deployment Guide for EKS/ECR](../../deployment/eks/README.md)
 - [Deployment Guide for EKS Fargate](../../deployment/eks-fargate/README.md)
 - [Deployment Guide for GKE/GCR](../../deployment/gke/README.md)
 - [Deployment Guide for OpenShift](../../deployment/openshift/README.md)

#### (Option 3) Use a custom Image URI

Image must be available at the specified URI; setting the image attribute will cause registry settings to be ignored. No image mirroring will be leveraged.

Example:
```yaml
image: myprivateregistry.internal.lan/falcon-container/falcon-sensor:6.47.0-3003.container.x86_64.Release.US-1
```

#### Image selection order

The operator chooses the FalconContainer image in the following order:

1. **`image`**: if set, this image is always used.
2. **CrowdStrike API lookup**: if Falcon API credentials are configured, the operator uses the CrowdStrike API to find the image for `version` (or the latest image if no version is set).
3. **Operator bundled image**: if no Falcon API credentials are configured, the operator uses the image referenced by the `RELATED_IMAGE_SIDECAR_SENSOR` environment variable. Only the OpenShift certified operator installed through OLM sets this variable.
4. If none of the above apply, the operator reports an error and does not deploy FalconContainer.

Falcon API credentials are considered configured when `falconSecret.enabled` is `true`. They are read from the `falconSecret` Secret in `installNamespace`; `falcon_api.client_id` and `falcon_api.client_secret` are no longer supported.

> [!NOTE]
> When Falcon API credentials are configured, the operator bundled image is never used, even if the CrowdStrike API lookup fails. In disconnected or `oc mirror` environments where the operator cannot pull the image returned by the CrowdStrike API, set `image` to your mirrored image.

### Install Steps
To install Falcon Container (assuming Falcon Operator is installed):
```sh
kubectl create -f https://raw.githubusercontent.com/crowdstrike/falcon-operator/main/config/samples/falcon_v1alpha1_falconcontainer.yaml --edit=true
```

### Uninstall Steps
To uninstall Falcon Container simply remove the FalconContainer resource. The operator will uninstall the Falcon Container product from the cluster.

```sh
kubectl delete falconcontainers.falcon.crowdstrike.com --all
```

### Namespace Reference

The following namespaces will be used by Falcon Operator.

| Namespace               | Description                                                      |
|:------------------------|:-----------------------------------------------------------------|
| falcon-system           | Used by Falcon Container product, runs the injector, and webhoook |
| falcon-operator         | Runs falcon-operator manager                                      |

### Sensor upgrades

To upgrade the sensor version, simply add and/or update the `version` field in the FalconContainer resource and apply the change. Alternatively if the `image` field was used instead of using the Falcon API credentials, add and/or update the `image` field in the FalconContainer resource and apply the change. The operator will detect the change and perform the upgrade.

> [!IMPORTANT]
> The operator will only upgrade the injector service. You will need to restart or roll your workload deployments to upgrade the sidecar version.

### Troubleshooting

- Falcon Operator modifies the FalconContainer CR based on what is happening in the cluster. You can get list the CR, Operator Version, and Sensor version by running the following:

  ```sh
  $ kubectl get falconcontainers.falcon.crowdstrike.com
  NAME                    OPERATOR VERSION   FALCON SENSOR
  falcon-sidecar-sensor   0.8.0              6.51.0-3401.container.x86_64.Release.US-1
  ```

  This is helpful information to use as a starting point for troubleshooting.
  You can get more insight by viewing the FalconContainer CRD in full detail by running the following command:

  ```sh
  kubectl get falconcontainers.falcon.crowdstrike.com -o yaml
  ```

- To review the logs of Falcon Operator:
  ```sh
  kubectl -n falcon-operator logs -f deploy/falcon-operator-controller-manager -c manager
  ```

- To review the logs of Falcon Container Sidecar Injector service:
  ```sh
  kubectl logs -n falcon-system -l "crowdstrike.com/provider=crowdstrike"
  ```

- To review the currently deployed version of the operator:
  ```sh
  kubectl get falconnodesensors -A -o=jsonpath='{.items[].status.version}'
  ```


### Additional Documentation
End-to-end guide(s) to install Falcon-operator together with FalconContainer resource.
 - [Deployment Guide for AKS/ACR](../../deployment/azure/README.md)
 - [Deployment Guide for EKS/ECR](../../deployment/eks/README.md)
 - [Deployment Guide for EKS Fargate](../../deployment/eks-fargate/README.md)
 - [Deployment Guide for GKE/GCR](../../deployment/gke/README.md)
 - [Deployment Guide for OpenShift](../../deployment/openshift/README.md)
