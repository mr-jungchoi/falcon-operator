package controllers

import (
	"context"
	"fmt"
	"reflect"
	"strconv"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/crowdstrike/falcon-operator/internal/controller/assets"
	k8sutils "github.com/crowdstrike/falcon-operator/internal/controller/common"
	"github.com/crowdstrike/falcon-operator/pkg/common"
	"github.com/crowdstrike/falcon-operator/pkg/falcon_api"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	types "k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func (r *FalconAdmissionReconciler) reconcileRegistryCABundleConfigMap(ctx context.Context, req ctrl.Request, log logr.Logger, falconAdmission *falconv1alpha1.FalconAdmission) (bool, error) {
	return r.reconcileGenericConfigMap(falconAdmission.Name+"-registry-certs", r.newCABundleConfigMap, ctx, req, log, falconAdmission)
}

func (r *FalconAdmissionReconciler) reconcileConfigMap(ctx context.Context, req ctrl.Request, log logr.Logger, falconAdmission *falconv1alpha1.FalconAdmission, cid string) (bool, error) {
	return r.reconcileGenericConfigMap(falconAdmission.Name+"-config", func(ctx context.Context, name string, fa *falconv1alpha1.FalconAdmission) (*corev1.ConfigMap, error) {
		return r.newConfigMap(ctx, name, fa, cid)
	}, ctx, req, log, falconAdmission)
}

// resolveCID returns the CID from falcon.cid, the falconSecret Secret, or falcon_api.cid, and otherwise looks it up
// with the Falcon API using the client from the Secret.
func (r *FalconAdmissionReconciler) resolveCID(ctx context.Context, falconAdmission *falconv1alpha1.FalconAdmission, secretData *k8sutils.FalconSecretData) (string, error) {
	switch {
	case secretData != nil && secretData.CID != nil:
		return *secretData.CID, nil
	case falconAdmission.Spec.Falcon.CID != nil:
		return *falconAdmission.Spec.Falcon.CID, nil
	case falconAdmission.Spec.FalconAPI != nil && falconAdmission.Spec.FalconAPI.CID != nil:
		return *falconAdmission.Spec.FalconAPI.CID, nil
	case falconAdmission.Spec.FalconAPI == nil && secretData == nil:
		return "", nil
	}
	return falcon_api.FalconCID(ctx, nil, secretData.APIConfig(cloudRegion(falconAdmission), ""))
}

func cloudRegion(falconAdmission *falconv1alpha1.FalconAdmission) string {
	if falconAdmission.Spec.FalconAPI != nil {
		return falconAdmission.Spec.FalconAPI.CloudRegion
	}
	return ""
}

func (r *FalconAdmissionReconciler) reconcileGenericConfigMap(name string, genFunc func(context.Context, string, *falconv1alpha1.FalconAdmission) (*corev1.ConfigMap, error), ctx context.Context, req ctrl.Request, log logr.Logger, falconAdmission *falconv1alpha1.FalconAdmission) (bool, error) {
	cm, err := genFunc(ctx, name, falconAdmission)
	if err != nil {
		return false, err
	}

	existingCM := &corev1.ConfigMap{}
	err = common.GetNamespacedObject(ctx, r.Client, r.Reader, types.NamespacedName{Name: name, Namespace: falconAdmission.Spec.InstallNamespace}, existingCM)

	if err != nil && apierrors.IsNotFound(err) {
		err = k8sutils.Create(r.Client, r.Scheme, ctx, req, log, falconAdmission, &falconAdmission.Status, cm)
		if err != nil {
			return false, err
		}

		return false, nil
	} else if err != nil {
		log.Error(err, "Failed to get FalconAdmission ConfigMap")
		return false, err
	}

	// TODO: Remove this check once we confirm SetGroupVersionKind before update is sufficient
	if !isOwnedByKacController(existingCM) {
		existingCM.TypeMeta = metav1.TypeMeta{
			APIVersion: corev1.SchemeGroupVersion.String(),
			Kind:       "ConfigMap",
		}
	}

	if !reflect.DeepEqual(cm.Data, existingCM.Data) {
		existingCM.Data = cm.Data
		existingCM.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("ConfigMap"))
		if err := k8sutils.Update(r.Client, ctx, req, log, falconAdmission, &falconAdmission.Status, existingCM); err != nil {
			return false, err
		}
		return true, nil
	}

	return false, nil
}

func (r *FalconAdmissionReconciler) newCABundleConfigMap(ctx context.Context, name string, falconAdmission *falconv1alpha1.FalconAdmission) (*corev1.ConfigMap, error) {
	data := make(map[string]string)
	if falconAdmission.Spec.Registry.TLS.CACertificate != "" {
		data["tls.crt"] = string(common.DecodeBase64Interface(falconAdmission.Spec.Registry.TLS.CACertificate))

		return assets.SensorConfigMap(name, falconAdmission.Spec.InstallNamespace, common.FalconSidecarSensor, data), nil
	}
	return &corev1.ConfigMap{}, fmt.Errorf("unable to determine contents of Registry TLS CACertificate attribute")
}

func (r *FalconAdmissionReconciler) newConfigMap(ctx context.Context, name string, falconAdmission *falconv1alpha1.FalconAdmission, cid string) (*corev1.ConfigMap, error) {
	data := common.MakeSensorEnvMap(falconAdmission.Spec.Falcon)
	admissionControlEnabled := falconAdmission.GetAdmissionControlEnabled()

	data["__CS_SNAPSHOTS_ENABLED"] = strconv.FormatBool(falconAdmission.Spec.AdmissionConfig.GetSnapshotsEnabled())
	data["__CS_SNAPSHOT_INTERVAL"] = falconAdmission.Spec.AdmissionConfig.GetSnapshotsInterval().String()
	data["__CS_WATCH_EVENTS_ENABLED"] = strconv.FormatBool(falconAdmission.Spec.AdmissionConfig.GetWatcherEnabled())
	data["__CS_VISIBILITY_CONFIGMAPS_ENABLED"] = strconv.FormatBool(falconAdmission.Spec.AdmissionConfig.GetConfigMapWatcherEnabled())

	data["FALCONCTL_OPT_CID"] = cid
	data["__CS_ADMISSION_CONTROL_ENABLED"] = strconv.FormatBool(admissionControlEnabled)

	return assets.SensorConfigMap(name, falconAdmission.Spec.InstallNamespace, common.FalconAdmissionController, data), nil
}

func (r *FalconAdmissionReconciler) reconcileClusterNameConfigMap(ctx context.Context, req ctrl.Request, log logr.Logger, falconAdmission *falconv1alpha1.FalconAdmission) (bool, error) {
	if falconAdmission.Spec.ClusterName == nil {
		changed, err := r.removeClusterNameConfigMapData(ctx, req, log, falconAdmission)
		return changed, err
	}
	return r.reconcileGenericConfigMap(common.FalconAdmissionClusterNameConfigMapName, r.newClusterNameConfigMap, ctx, req, log, falconAdmission)
}

func (r *FalconAdmissionReconciler) newClusterNameConfigMap(ctx context.Context, name string, falconAdmission *falconv1alpha1.FalconAdmission) (*corev1.ConfigMap, error) {
	return assets.SensorConfigMap(name, falconAdmission.Spec.InstallNamespace, common.FalconAdmissionController, map[string]string{"ClusterName": *falconAdmission.Spec.ClusterName}), nil
}

func (r *FalconAdmissionReconciler) removeClusterNameConfigMapData(ctx context.Context, req ctrl.Request, log logr.Logger, falconAdmission *falconv1alpha1.FalconAdmission) (bool, error) {
	existingCM := &corev1.ConfigMap{}
	err := common.GetNamespacedObject(ctx, r.Client, r.Reader, types.NamespacedName{Name: common.FalconAdmissionClusterNameConfigMapName, Namespace: falconAdmission.Spec.InstallNamespace}, existingCM)
	if err != nil {
		return false, nil
	}

	if !isOwnedByKacController(existingCM) {
		if _, exists := existingCM.Data["ClusterName"]; exists {
			delete(existingCM.Data, "ClusterName")
			existingCM.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("ConfigMap"))
			if err := k8sutils.Update(r.Client, ctx, req, log, falconAdmission, &falconAdmission.Status, existingCM); err != nil {
				return false, err
			}
			return true, nil
		}
	}

	return false, nil
}

func isOwnedByKacController(obj client.Object) bool {
	gvk := schema.GroupVersionKind{
		Group:   "falcon.crowdstrike.com",
		Version: "v1alpha1",
		Kind:    "FalconAdmission",
	}

	for _, ref := range obj.GetOwnerReferences() {
		if ref.APIVersion == gvk.GroupVersion().String() &&
			ref.Kind == gvk.Kind &&
			ref.Controller != nil && *ref.Controller {
			return true
		}
	}
	return false
}
