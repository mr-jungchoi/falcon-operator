// Package secretwatch reconciles a Falcon resource when a Secret it points at is written, so that credentials the user
// rotates reach the pods. It watches Secret metadata only, from a cache of its own.
//
// The manager cache limits Secrets to those labeled crowdstrike.com/name=secret, and a metadata watch of Secrets would
// share that selector, so it would never see the Secret a user created. Users are not asked to label their Secrets:
// this package adds a second, metadata-only informer for all Secrets instead. No Secret data is held in memory, only
// the name, namespace, labels and resourceVersion.
package secretwatch

import (
	"context"
	"fmt"
	"time"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

// MapFunc maps a Secret to the requests of the resources that reference it.
type MapFunc func(ctx context.Context, secret client.Object) []reconcile.Request

// New returns a metadata-only cache for all Secrets, added to mgr so it starts and stops with it. Its informer lists
// and watches Secret metadata through the metadata API, so the data of a Secret is never sent to the operator by it.
func New(mgr manager.Manager) (cache.Cache, error) {
	resync := 10 * time.Hour
	c, err := cache.New(mgr.GetConfig(), cache.Options{Scheme: mgr.GetScheme(), Mapper: mgr.GetRESTMapper(), SyncPeriod: &resync})
	if err != nil {
		return nil, fmt.Errorf("creating the Secret metadata cache: %w", err)
	}
	if err := mgr.Add(c); err != nil {
		return nil, fmt.Errorf("adding the Secret metadata cache: %w", err)
	}
	return c, nil
}

// Source returns a watch of Secret metadata from c that enqueues the requests mapFn returns. It is for
// controller-runtime's Controller.Watch or builder.WatchesRawSource.
func Source(c cache.Cache, mapFn MapFunc) source.Source {
	obj := &metav1.PartialObjectMetadata{}
	obj.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
	return source.Kind(c, client.Object(obj), handler.TypedEnqueueRequestsFromMapFunc[client.Object, reconcile.Request](
		handler.MapFunc(mapFn)))
}

// matches reports whether secret is the one fs names for a resource with installNamespace. It matches installNamespace
// and, when a resource still sets the deprecated falconSecret.namespace, that namespace too, so a Secret created where the error message asks reconciles
// the resource that still names another namespace.
func matches(fs falconv1alpha1.FalconSecret, installNamespace string, secret client.Object) bool {
	if !fs.Enabled || fs.SecretName != secret.GetName() {
		return false
	}
	return secret.GetNamespace() == installNamespace || (fs.Namespace != "" && secret.GetNamespace() == fs.Namespace)
}

func list(ctx context.Context, c client.Client, l client.ObjectList) bool {
	return c.List(ctx, l) == nil
}

// NodeSensors maps a Secret to the FalconNodeSensors whose falconSecret names it.
func NodeSensors(c client.Client) MapFunc {
	return func(ctx context.Context, secret client.Object) []reconcile.Request {
		l := &falconv1alpha1.FalconNodeSensorList{}
		if !list(ctx, c, l) {
			return nil
		}
		var reqs []reconcile.Request
		for i := range l.Items {
			if matches(l.Items[i].Spec.FalconSecret, l.Items[i].Spec.InstallNamespace, secret) {
				reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&l.Items[i])})
			}
		}
		return reqs
	}
}

// Admissions maps a Secret to the FalconAdmissions whose falconSecret names it.
func Admissions(c client.Client) MapFunc {
	return func(ctx context.Context, secret client.Object) []reconcile.Request {
		l := &falconv1alpha1.FalconAdmissionList{}
		if !list(ctx, c, l) {
			return nil
		}
		var reqs []reconcile.Request
		for i := range l.Items {
			if matches(l.Items[i].Spec.FalconSecret, l.Items[i].Spec.InstallNamespace, secret) {
				reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&l.Items[i])})
			}
		}
		return reqs
	}
}

// ImageAnalyzers maps a Secret to the FalconImageAnalyzers whose falconSecret names it.
func ImageAnalyzers(c client.Client) MapFunc {
	return func(ctx context.Context, secret client.Object) []reconcile.Request {
		l := &falconv1alpha1.FalconImageAnalyzerList{}
		if !list(ctx, c, l) {
			return nil
		}
		var reqs []reconcile.Request
		for i := range l.Items {
			if matches(l.Items[i].Spec.FalconSecret, l.Items[i].Spec.InstallNamespace, secret) {
				reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&l.Items[i])})
			}
		}
		return reqs
	}
}

// ClusterGuards maps a Secret to the FalconClusterGuards whose falconSecret names it.
func ClusterGuards(c client.Client) MapFunc {
	return func(ctx context.Context, secret client.Object) []reconcile.Request {
		l := &falconv1alpha1.FalconClusterGuardList{}
		if !list(ctx, c, l) {
			return nil
		}
		var reqs []reconcile.Request
		for i := range l.Items {
			if matches(l.Items[i].Spec.FalconSecret, l.Items[i].Spec.InstallNamespace, secret) {
				reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&l.Items[i])})
			}
		}
		return reqs
	}
}

// Containers maps a Secret to the FalconContainers whose falconSecret names it, or whose AI-DR Secret it is. The AI-DR
// Secret is read by customer pods, which the operator never restarts; the FalconContainer is reconciled so that it can
// report a target namespace that does not have the Secret yet.
func Containers(c client.Client) MapFunc {
	return func(ctx context.Context, secret client.Object) []reconcile.Request {
		l := &falconv1alpha1.FalconContainerList{}
		if !list(ctx, c, l) {
			return nil
		}
		var reqs []reconcile.Request
		for i := range l.Items {
			fc := &l.Items[i]
			if matches(fc.Spec.FalconSecret, fc.Spec.InstallNamespace, secret) || aidrMatches(fc, secret) {
				reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(fc)})
			}
		}
		return reqs
	}
}

func aidrMatches(fc *falconv1alpha1.FalconContainer, secret client.Object) bool {
	aitap := fc.Spec.Injector.AITap
	if !aitap.UseExistingSecret || aitap.SecretName() != secret.GetName() {
		return false
	}
	if secret.GetNamespace() == fc.Spec.InstallNamespace {
		return false
	}
	if aitap.AllNamespaces {
		return true
	}
	for _, ns := range aitap.Namespaces {
		if ns == secret.GetNamespace() {
			return true
		}
	}
	return false
}
