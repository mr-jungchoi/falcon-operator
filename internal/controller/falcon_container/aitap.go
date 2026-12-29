package falcon

import (
	"context"
	"fmt"
	"slices"
	"strings"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

var aitapExcludedNamespaces = []string{
	"kube-public",
	"kube-system",
	"kube-node-lease",
	"falcon-system",
	"falcon-kac",
	"falcon-iar",
}

// reconcileAITapSecrets validates the AI-DR configuration and returns the target namespaces that do not have the
// Secret yet. The operator never creates, copies or updates an AI-DR Secret: the user creates it in each target
// namespace, and the injected application pods read it. A namespace without it is reported by name, so the user knows
// where to create it; no value is read.
func (r *FalconContainerReconciler) reconcileAITapSecrets(ctx context.Context, log logr.Logger, falconContainer *falconv1alpha1.FalconContainer) ([]string, error) {
	if err := falconContainer.Spec.Injector.AITap.Validate(); err != nil {
		return nil, err
	}

	aitap := falconContainer.Spec.Injector.AITap
	if !aitap.UseExistingSecret {
		return nil, nil
	}

	targetNamespaces, err := r.getAITapTargetNamespaces(ctx, log, falconContainer)
	if err != nil {
		return nil, fmt.Errorf("unable to determine target namespaces for AITap secrets: %v", err)
	}

	secretName := aitap.SecretName()
	var missing []string
	for _, ns := range targetNamespaces {
		secret := &metav1.PartialObjectMetadata{}
		secret.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
		if err := r.Reader.Get(ctx, types.NamespacedName{Name: secretName, Namespace: ns}, secret); err != nil {
			if errors.IsNotFound(err) {
				missing = append(missing, ns)
				continue
			}
			return nil, fmt.Errorf("unable to look up AITap secret %s in namespace %s: %v", secretName, ns, err)
		}
	}
	slices.Sort(missing)
	return missing, nil
}

func (r *FalconContainerReconciler) getAITapTargetNamespaces(ctx context.Context, log logr.Logger, falconContainer *falconv1alpha1.FalconContainer) ([]string, error) {
	excludedNamespaces := append(aitapExcludedNamespaces, falconContainer.Spec.InstallNamespace)

	if falconContainer.Spec.Injector.AITap.AllNamespaces {
		nsList := &corev1.NamespaceList{}
		if err := r.Reader.List(ctx, nsList); err != nil {
			return nil, fmt.Errorf("unable to list namespaces: %v", err)
		}
		var targetNamespaces []string
		for _, ns := range nsList.Items {
			if slices.Contains(excludedNamespaces, ns.Name) || strings.HasPrefix(ns.Name, "openshift") {
				continue
			}

			targetNamespaces = append(targetNamespaces, ns.Name)
		}
		log.Info("AITap AllNamespaces enabled", "count", len(targetNamespaces))
		return targetNamespaces, nil
	}

	if len(falconContainer.Spec.Injector.AITap.Namespaces) > 0 {
		var targetNamespaces []string
		for _, ns := range falconContainer.Spec.Injector.AITap.Namespaces {
			ns = strings.TrimSpace(ns)
			if ns == "" || slices.Contains(excludedNamespaces, ns) || strings.HasPrefix(ns, "openshift") {
				continue
			}

			targetNamespaces = append(targetNamespaces, ns)
		}
		log.Info("AITap namespaces configured", "namespaces", targetNamespaces)
		return targetNamespaces, nil
	}

	return nil, nil
}
