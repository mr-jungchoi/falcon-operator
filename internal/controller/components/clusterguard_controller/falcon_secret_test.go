package clusterguard_controller

import (
	"context"
	"testing"

	k8sutils "github.com/crowdstrike/falcon-operator/internal/controller/common"
	pkgcommon "github.com/crowdstrike/falcon-operator/pkg/common"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

func controllerDeployment(t *testing.T, r *fakeReconciler) *appsv1.Deployment {
	t.Helper()
	dep := &appsv1.Deployment{}
	key := types.NamespacedName{Name: pkgcommon.ClusterGuardControllerDeploymentName, Namespace: testNamespace}
	if err := r.Get(context.Background(), key, dep); err != nil {
		t.Fatal(err)
	}
	return dep
}

func TestDeployment_EveryContainerReadsTheProvisioningTokenFromTheUserSecret(t *testing.T) {
	// Catches: a container (falcon-ac, falcon-client, falcon-watcher) that reads the token from the ConfigMap or not at all.
	r, _, a := newTestController(t)
	a.cfg.FalconSecret = &k8sutils.FalconSecretData{Name: "falcon-creds", Namespace: testNamespace, ResourceVersion: "7"}
	if err := a.reconcileDeployment(context.Background()); err != nil {
		t.Fatal(err)
	}
	dep := controllerDeployment(t, r)
	if len(dep.Spec.Template.Spec.Containers) != 3 {
		t.Fatalf("containers = %d, want 3", len(dep.Spec.Template.Spec.Containers))
	}
	for _, c := range dep.Spec.Template.Spec.Containers {
		var ref *corev1.SecretKeySelector
		for _, e := range c.Env {
			if e.Name == "FALCONCTL_OPT_PROVISIONING_TOKEN" && e.ValueFrom != nil {
				ref = e.ValueFrom.SecretKeyRef
			}
		}
		if ref == nil || ref.Name != "falcon-creds" || ref.Key != "falcon-provisioning-token" || ref.Optional == nil || !*ref.Optional {
			t.Errorf("%s token ref = %+v", c.Name, ref)
		}
	}
	if got := dep.Spec.Template.Annotations[pkgcommon.FalconSecretVersionAnnotation]; got != "7" {
		t.Errorf("annotation = %q, want 7", got)
	}
}

func TestDeployment_ConfigMapHasNoCredential(t *testing.T) {
	_, _, a := newTestController(t)
	a.cfg.Falcon.PToken = "0123abcd" // a deprecated value that must never reach the ConfigMap
	if _, ok := a.configMap().Data["FALCONCTL_OPT_PROVISIONING_TOKEN"]; ok {
		t.Error("the ConfigMap must not hold the provisioning token")
	}
}

func TestDeployment_RollsWhenTheSecretVersionChangesAndNotOtherwise(t *testing.T) {
	r, _, a := newTestController(t)
	a.cfg.FalconSecret = &k8sutils.FalconSecretData{Name: "falcon-creds", Namespace: testNamespace, ResourceVersion: "7"}
	ctx := context.Background()
	if err := a.reconcileDeployment(ctx); err != nil {
		t.Fatal(err)
	}
	first := controllerDeployment(t, r)
	if err := a.reconcileDeployment(ctx); err != nil {
		t.Fatal(err)
	}
	if again := controllerDeployment(t, r); again.ResourceVersion != first.ResourceVersion {
		t.Errorf("an unchanged Secret updated the Deployment: %s -> %s", first.ResourceVersion, again.ResourceVersion)
	}

	a.cfg.FalconSecret.ResourceVersion = "8"
	if err := a.reconcileDeployment(ctx); err != nil {
		t.Fatal(err)
	}
	if got := controllerDeployment(t, r).Spec.Template.Annotations[pkgcommon.FalconSecretVersionAnnotation]; got != "8" {
		t.Errorf("annotation = %q, want 8", got)
	}
}

func TestDeployment_UpdatesOneAnOlderOperatorCreatedInPlace(t *testing.T) {
	r, _, a := newTestController(t)
	ctx := context.Background()
	if err := a.reconcileDeployment(ctx); err != nil {
		t.Fatal(err)
	}
	a.cfg.FalconSecret = &k8sutils.FalconSecretData{Name: "falcon-creds", Namespace: testNamespace, ResourceVersion: "7"}
	if err := a.reconcileDeployment(ctx); err != nil {
		t.Fatal(err)
	}
	dep := controllerDeployment(t, r)
	for _, c := range dep.Spec.Template.Spec.Containers {
		found := false
		for _, e := range c.Env {
			found = found || (e.Name == "FALCONCTL_OPT_PROVISIONING_TOKEN" && e.ValueFrom != nil)
		}
		if !found {
			t.Errorf("%s was not updated to read the Secret", c.Name)
		}
	}
	if dep.Spec.Template.Annotations[pkgcommon.FalconSecretVersionAnnotation] != "7" {
		t.Error("the version annotation was not set")
	}
}
