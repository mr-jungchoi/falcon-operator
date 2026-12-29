package image_analyzer

import (
	"context"
	"testing"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	k8sutils "github.com/crowdstrike/falcon-operator/internal/controller/common"
	pkgcommon "github.com/crowdstrike/falcon-operator/pkg/common"
	corev1 "k8s.io/api/core/v1"
)

func iaWithSecret(r *fakeReconciler, version string) *ImageAnalyzer {
	owner := ownerCR()
	ia := newTestIA(r, owner, falconv1alpha1.FalconClusterGuardImageAnalyzerSpec{})
	ia.cfg.FalconSecret = &k8sutils.FalconSecretData{Name: "falcon-creds", Namespace: testNamespace, ResourceVersion: version}
	return ia
}

func envByName(c corev1.Container, name string) *corev1.EnvVar {
	for i := range c.Env {
		if c.Env[i].Name == name {
			return &c.Env[i]
		}
	}
	return nil
}

func TestDeployment_ReadsTheAPIClientFromTheUserSecret(t *testing.T) {
	// Catches: the API client missing from the pod, or marked optional so the pod starts without it.
	owner := ownerCR()
	r := newFakeReconciler(owner)
	ia := iaWithSecret(r, "7")
	dep := reconcileAndGetDeployment(t, ia, r)

	c := dep.Spec.Template.Spec.Containers[0]
	for env, key := range map[string]string{"AGENT_CLIENT_ID": "falcon-client-id", "AGENT_CLIENT_SECRET": "falcon-client-secret"} {
		e := envByName(c, env)
		if e == nil || e.Value != "" || e.ValueFrom == nil || e.ValueFrom.SecretKeyRef == nil {
			t.Fatalf("%s = %+v, want a secretKeyRef", env, e)
		}
		ref := e.ValueFrom.SecretKeyRef
		if ref.Name != "falcon-creds" || ref.Key != key || ref.Optional == nil || *ref.Optional {
			t.Errorf("%s ref = %+v, want required key %s of falcon-creds", env, ref, key)
		}
	}
	if got := dep.Spec.Template.Annotations[pkgcommon.FalconSecretVersionAnnotation]; got != "7" {
		t.Errorf("annotation = %q, want the Secret resourceVersion 7", got)
	}
}

func TestDeployment_RollsWhenTheSecretVersionChangesAndNotOtherwise(t *testing.T) {
	// Catches: no rollout on rotation, and a rollout on every reconcile.
	owner := ownerCR()
	r := newFakeReconciler(owner)
	ia := iaWithSecret(r, "7")
	first := reconcileAndGetDeployment(t, ia, r)

	again := reconcileAndGetDeployment(t, ia, r)
	if again.ResourceVersion != first.ResourceVersion {
		t.Errorf("an unchanged Secret updated the Deployment: %s -> %s", first.ResourceVersion, again.ResourceVersion)
	}

	ia.cfg.FalconSecret.ResourceVersion = "8"
	rolled := reconcileAndGetDeployment(t, ia, r)
	if got := rolled.Spec.Template.Annotations[pkgcommon.FalconSecretVersionAnnotation]; got != "8" {
		t.Errorf("annotation = %q, want 8 after the Secret changed", got)
	}
}

func TestDeployment_UpdatesOneAnOlderOperatorCreatedInPlace(t *testing.T) {
	// Catches: the update path comparing env only for proxy variables, leaving the old ConfigMap-based workload.
	owner := ownerCR()
	r := newFakeReconciler(owner)
	plain := newTestIA(r, owner, falconv1alpha1.FalconClusterGuardImageAnalyzerSpec{})
	reconcileAndGetDeployment(t, plain, r)
	if envByName(getDeployment(t, r).Spec.Template.Spec.Containers[0], "AGENT_CLIENT_ID") != nil {
		t.Fatal("precondition: the older Deployment has no secretKeyRef")
	}

	ia := iaWithSecret(r, "7")
	dep := reconcileAndGetDeployment(t, ia, r)
	if envByName(dep.Spec.Template.Spec.Containers[0], "AGENT_CLIENT_ID") == nil {
		t.Error("the existing Deployment was not updated to read the Secret")
	}
	if got := dep.Spec.Template.Annotations[pkgcommon.FalconSecretVersionAnnotation]; got != "7" {
		t.Errorf("annotation = %q, want 7: the pods must roll to pick up the new env", got)
	}
}

func TestDeployment_DropsTheReferencesWhenFalconSecretIsTurnedOff(t *testing.T) {
	owner := ownerCR()
	r := newFakeReconciler(owner)
	reconcileAndGetDeployment(t, iaWithSecret(r, "7"), r)
	dep := reconcileAndGetDeployment(t, newTestIA(r, owner, falconv1alpha1.FalconClusterGuardImageAnalyzerSpec{}), r)
	if envByName(dep.Spec.Template.Spec.Containers[0], "AGENT_CLIENT_ID") != nil {
		t.Error("AGENT_CLIENT_ID is still set after falconSecret was turned off")
	}
	if _, ok := dep.Spec.Template.Annotations[pkgcommon.FalconSecretVersionAnnotation]; ok {
		t.Error("the version annotation is still set after falconSecret was turned off")
	}
	_ = context.Background
}
