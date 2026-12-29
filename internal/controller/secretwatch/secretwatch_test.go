package secretwatch

import (
	"context"
	"testing"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

func secretMeta(ns, name string) *metav1.PartialObjectMetadata {
	m := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
	m.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Secret"))
	return m
}

func newClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(s))
	require.NoError(t, falconv1alpha1.AddToScheme(s))
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
}

func fs(name string) falconv1alpha1.FalconSecret {
	return falconv1alpha1.FalconSecret{Enabled: true, SecretName: name}
}

func TestMapToNodeSensors(t *testing.T) {
	// Catches: matching on name alone (a Secret of the same name in another namespace), ignoring a disabled
	// falconSecret, and missing a resource that omits namespace and so uses installNamespace.
	c := newClient(t,
		&falconv1alpha1.FalconNodeSensor{ObjectMeta: metav1.ObjectMeta{Name: "uses-it"},
			Spec: falconv1alpha1.FalconNodeSensorSpec{InstallNamespace: "falcon-system", FalconSecret: fs("creds")}},
		&falconv1alpha1.FalconNodeSensor{ObjectMeta: metav1.ObjectMeta{Name: "other-namespace"},
			Spec: falconv1alpha1.FalconNodeSensorSpec{InstallNamespace: "elsewhere", FalconSecret: fs("creds")}},
		&falconv1alpha1.FalconNodeSensor{ObjectMeta: metav1.ObjectMeta{Name: "other-secret"},
			Spec: falconv1alpha1.FalconNodeSensorSpec{InstallNamespace: "falcon-system", FalconSecret: fs("different")}},
		&falconv1alpha1.FalconNodeSensor{ObjectMeta: metav1.ObjectMeta{Name: "disabled"},
			Spec: falconv1alpha1.FalconNodeSensorSpec{InstallNamespace: "falcon-system", FalconSecret: falconv1alpha1.FalconSecret{SecretName: "creds"}}},
	)
	got := NodeSensors(c)(context.Background(), secretMeta("falcon-system", "creds"))
	assert.Equal(t, []reconcile.Request{{NamespacedName: types.NamespacedName{Name: "uses-it"}}}, got)
}

func TestMapUsesTheDeprecatedNamespaceWhenSet(t *testing.T) {
	// A resource that still names a namespace other than installNamespace is reported by its controller; the watch
	// still enqueues it for a Secret in the namespace it names, so that fixing the Secret clears the condition.
	fsNs := fs("creds")
	fsNs.Namespace = "falcon-secrets"
	c := newClient(t, &falconv1alpha1.FalconAdmission{ObjectMeta: metav1.ObjectMeta{Name: "kac", Namespace: "x"},
		Spec: falconv1alpha1.FalconAdmissionSpec{InstallNamespace: "falcon-kac", FalconSecret: fsNs}})
	assert.Len(t, Admissions(c)(context.Background(), secretMeta("falcon-secrets", "creds")), 1)
	assert.Len(t, Admissions(c)(context.Background(), secretMeta("falcon-kac", "creds")), 1,
		"a Secret created in installNamespace, as the error asks, enqueues the resource too")
}

func TestMapToEveryKind(t *testing.T) {
	c := newClient(t,
		&falconv1alpha1.FalconAdmission{ObjectMeta: metav1.ObjectMeta{Name: "kac", Namespace: "n"}, Spec: falconv1alpha1.FalconAdmissionSpec{InstallNamespace: "ns", FalconSecret: fs("creds")}},
		&falconv1alpha1.FalconImageAnalyzer{ObjectMeta: metav1.ObjectMeta{Name: "iar", Namespace: "n"}, Spec: falconv1alpha1.FalconImageAnalyzerSpec{InstallNamespace: "ns", FalconSecret: fs("creds")}},
		&falconv1alpha1.FalconContainer{ObjectMeta: metav1.ObjectMeta{Name: "fc"}, Spec: falconv1alpha1.FalconContainerSpec{InstallNamespace: "ns", FalconSecret: fs("creds")}},
		&falconv1alpha1.FalconClusterGuard{ObjectMeta: metav1.ObjectMeta{Name: "fcg"}, Spec: falconv1alpha1.FalconClusterGuardSpec{InstallNamespace: "ns", FalconSecret: fs("creds")}},
	)
	ctx := context.Background()
	obj := secretMeta("ns", "creds")
	assert.Equal(t, []reconcile.Request{{NamespacedName: types.NamespacedName{Name: "kac", Namespace: "n"}}}, Admissions(c)(ctx, obj))
	assert.Equal(t, []reconcile.Request{{NamespacedName: types.NamespacedName{Name: "iar", Namespace: "n"}}}, ImageAnalyzers(c)(ctx, obj))
	assert.Equal(t, []reconcile.Request{{NamespacedName: types.NamespacedName{Name: "fc"}}}, Containers(c)(ctx, obj))
	assert.Equal(t, []reconcile.Request{{NamespacedName: types.NamespacedName{Name: "fcg"}}}, ClusterGuards(c)(ctx, obj))
}

func TestContainerMapsTheAIDRSecretToo(t *testing.T) {
	// Catches: rotation of the AI-DR Secret never reaching the FalconContainer that points at it.
	c := newClient(t, &falconv1alpha1.FalconContainer{ObjectMeta: metav1.ObjectMeta{Name: "fc"},
		Spec: falconv1alpha1.FalconContainerSpec{InstallNamespace: "falcon-system", Injector: falconv1alpha1.FalconContainerInjectorSpec{
			AITap: falconv1alpha1.AITapSpec{UseExistingSecret: true, AidrSecretName: "aidr", Namespaces: []string{"app1", "app2"}, AidrCollectorBaseApiUrl: "https://x.example"}}}})
	ctx := context.Background()
	assert.Len(t, Containers(c)(ctx, secretMeta("app1", "aidr")), 1)
	assert.Len(t, Containers(c)(ctx, secretMeta("app2", "aidr")), 1)
	assert.Empty(t, Containers(c)(ctx, secretMeta("app3", "aidr")), "a namespace outside the AITap list")
	assert.Empty(t, Containers(c)(ctx, secretMeta("app1", "unrelated")))
}

func TestContainerMapsAllNamespacesAIDRSecret(t *testing.T) {
	c := newClient(t, &falconv1alpha1.FalconContainer{ObjectMeta: metav1.ObjectMeta{Name: "fc"},
		Spec: falconv1alpha1.FalconContainerSpec{InstallNamespace: "falcon-system", Injector: falconv1alpha1.FalconContainerInjectorSpec{
			AITap: falconv1alpha1.AITapSpec{UseExistingSecret: true, AidrSecretName: "aidr", AllNamespaces: true, AidrCollectorBaseApiUrl: "https://x.example"}}}})
	ctx := context.Background()
	assert.Len(t, Containers(c)(ctx, secretMeta("any-namespace", "aidr")), 1)
	assert.Empty(t, Containers(c)(ctx, secretMeta("falcon-system", "aidr")), "the install namespace is excluded from AITap")
}
