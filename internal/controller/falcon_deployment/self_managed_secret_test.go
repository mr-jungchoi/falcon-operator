package falcon

import (
	"context"
	"errors"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/crowdstrike/falcon-operator/internal/crdtest"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

var _ = Describe("FalconDeployment self-managed falconSecret", func() {
	ctx := context.Background()

	var (
		reconciler *FalconDeploymentReconciler
		recorder   *events.FakeRecorder
	)

	BeforeEach(func() {
		recorder = events.NewFakeRecorder(20)
		reconciler = &FalconDeploymentReconciler{Client: k8sClient, Reader: k8sClient, Scheme: k8sClient.Scheme(), Recorder: recorder}
		for _, obj := range []client.Object{
			&falconv1alpha1.FalconAdmission{}, &falconv1alpha1.FalconNodeSensor{},
			&falconv1alpha1.FalconImageAnalyzer{}, &falconv1alpha1.FalconContainer{},
		} {
			Expect(k8sClient.DeleteAllOf(ctx, obj)).To(Succeed())
		}
	})

	AfterEach(func() {
		Expect(k8sClient.DeleteAllOf(ctx, &falconv1alpha1.FalconDeployment{})).To(Succeed())
		for _, obj := range []client.Object{
			&falconv1alpha1.FalconAdmission{}, &falconv1alpha1.FalconNodeSensor{},
			&falconv1alpha1.FalconImageAnalyzer{}, &falconv1alpha1.FalconContainer{},
		} {
			Expect(k8sClient.DeleteAllOf(ctx, obj)).To(Succeed())
		}
	})

	newFD := func(name string, fs falconv1alpha1.FalconSecret) *falconv1alpha1.FalconDeployment {
		cid := "1234567890ABCDEF1234567890ABCDEF-12"
		registry := falconv1alpha1.RegistrySpec{Type: falconv1alpha1.RegistryTypeCrowdStrike}
		fd := &falconv1alpha1.FalconDeployment{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: falconv1alpha1.FalconDeploymentSpec{
				FalconAPI:                 &falconv1alpha1.FalconAPI{CID: &cid, CloudRegion: "us-1"},
				Registry:                  registry,
				FalconSecret:              fs,
				DeployAdmissionController: ptr.To(true),
				DeployNodeSensor:          ptr.To(true),
				DeployImageAnalyzer:       ptr.To(true),
				DeployContainerSensor:     ptr.To(true),
				DeployClusterGuard:        ptr.To(false),
				FalconAdmission:           falconv1alpha1.FalconAdmissionSpec{Registry: registry, InstallNamespace: "fd-kac"},
				FalconNodeSensor:          falconv1alpha1.FalconNodeSensorSpec{InstallNamespace: "fd-node"},
				FalconImageAnalyzer:       falconv1alpha1.FalconImageAnalyzerSpec{Registry: registry, InstallNamespace: "fd-iar"},
				FalconContainerSensor:     falconv1alpha1.FalconContainerSpec{Registry: registry, InstallNamespace: "fd-container"},
			},
		}
		return fd
	}

	It("passes secretName to every child and leaves namespace unset, so each looks in its own installNamespace", func() {
		// Catches: copying a namespace into the children, which would send a pod to read a Secret it cannot read.
		fd := newFD("fd-secret-ns", falconv1alpha1.FalconSecret{Enabled: true, SecretName: "falcon-creds"})
		Expect(k8sClient.Create(ctx, fd)).To(Succeed())
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(fd)})
		Expect(err).NotTo(HaveOccurred())

		want := falconv1alpha1.FalconSecret{Enabled: true, SecretName: "falcon-creds"}
		admission := &falconv1alpha1.FalconAdmission{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "falcon-kac", Namespace: "fd-kac"}, admission)).To(Succeed())
		Expect(admission.Spec.FalconSecret).To(Equal(want))
		node := &falconv1alpha1.FalconNodeSensor{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "falcon-node-sensor", Namespace: "fd-node"}, node)).To(Succeed())
		Expect(node.Spec.FalconSecret).To(Equal(want))
		container := &falconv1alpha1.FalconContainer{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "falcon-container-sensor", Namespace: "fd-container"}, container)).To(Succeed())
		Expect(container.Spec.FalconSecret).To(Equal(want))
		iar := &falconv1alpha1.FalconImageAnalyzer{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "falcon-image-analyzer"}, iar)).To(Succeed())
		Expect(iar.Spec.FalconSecret).To(Equal(want))
	})

	It("clears a deprecated top-level falconSecret.namespace when copying it to the children", func() {
		// Catches: a stale namespace on a FalconDeployment that was written for the old layout. A FalconDeployment has no
		// installNamespace of its own, so no rule rejects it; the controller drops it instead.
		fd := newFD("fd-stale-ns", falconv1alpha1.FalconSecret{Enabled: true, SecretName: "falcon-creds", Namespace: "falcon-secrets"})
		Expect(k8sClient.Create(ctx, fd)).To(Succeed())
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(fd)})
		Expect(err).NotTo(HaveOccurred())

		node := &falconv1alpha1.FalconNodeSensor{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "falcon-node-sensor", Namespace: "fd-node"}, node)).To(Succeed())
		Expect(node.Spec.FalconSecret.Namespace).To(BeEmpty())
		Expect(node.Spec.FalconSecret.SecretName).To(Equal("falcon-creds"))
	})

	It("keeps a child override of falconSecret, with its namespace cleared as well", func() {
		fd := newFD("fd-override", falconv1alpha1.FalconSecret{Enabled: true, SecretName: "falcon-creds"})
		fd.Spec.FalconNodeSensor.FalconSecret = falconv1alpha1.FalconSecret{Enabled: true, SecretName: "node-creds"}
		Expect(k8sClient.Create(ctx, fd)).To(Succeed())
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(fd)})
		Expect(err).NotTo(HaveOccurred())

		node := &falconv1alpha1.FalconNodeSensor{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "falcon-node-sensor", Namespace: "fd-node"}, node)).To(Succeed())
		Expect(node.Spec.FalconSecret.SecretName).To(Equal("node-creds"))
		admission := &falconv1alpha1.FalconAdmission{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "falcon-kac", Namespace: "fd-kac"}, admission)).To(Succeed())
		Expect(admission.Spec.FalconSecret.SecretName).To(Equal("falcon-creds"))
	})

	Context("when the FalconDeployment sets credential fields", func() {
		withInline := func() *falconv1alpha1.FalconDeployment {
			fd := newFD("fd-inline", falconv1alpha1.FalconSecret{})
			fd.Spec.FalconAPI.ClientId = "inline-id-value"
			fd.Spec.FalconAPI.ClientSecret = "inline-secret-value"
			fd.Spec.FalconNodeSensor.Falcon.PToken = "0123abcd"
			fd.Spec.FalconContainerSensor.Injector.AITap.AidrCollectorApiToken = "inline-aidr-value"
			return fd
		}

		It("stops with a terminal error naming each field, including the child sections, and creates no child", func() {
			fd := withInline()
			Expect(crdtest.Seed(ctx, k8sClient, fd)).To(Succeed())
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(fd)})
			Expect(errors.Is(err, reconcile.TerminalError(nil))).To(BeTrue())
			for _, f := range []string{"spec.falcon_api.client_id", "spec.falcon_api.client_secret",
				"spec.falconNodeSensor.falcon.provisioning_token", "spec.falconContainerSensor.injector.aitap.aidrCollectorApiToken"} {
				Expect(err.Error()).To(ContainSubstring(f))
			}
			for _, v := range []string{"inline-secret-value", "inline-aidr-value", "0123abcd"} {
				Expect(err.Error()).NotTo(ContainSubstring(v))
			}

			stored := &falconv1alpha1.FalconDeployment{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(fd), stored)).To(Succeed())
			cond := meta.FindStatusCondition(stored.Status.Conditions, falconv1alpha1.ConditionFailed)
			Expect(cond).NotTo(BeNil())
			Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonUnsupportedField))
			Expect(recorder.Events).To(HaveLen(1))

			list := &falconv1alpha1.FalconNodeSensorList{}
			Expect(k8sClient.List(ctx, list)).To(Succeed())
			Expect(list.Items).To(BeEmpty(), "no child is created or changed")
		})

		It("resumes, and clears the condition, once the fields are removed", func() {
			fd := withInline()
			Expect(crdtest.Seed(ctx, k8sClient, fd)).To(Succeed())
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(fd)})
			Expect(err).To(HaveOccurred())

			latest := &falconv1alpha1.FalconDeployment{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(fd), latest)).To(Succeed())
			latest.Spec.FalconAPI.ClientId = ""
			latest.Spec.FalconAPI.ClientSecret = ""
			latest.Spec.FalconNodeSensor.Falcon.PToken = ""
			latest.Spec.FalconContainerSensor.Injector.AITap.AidrCollectorApiToken = ""
			latest.Spec.FalconSecret = falconv1alpha1.FalconSecret{Enabled: true, SecretName: "falcon-creds"}
			Expect(k8sClient.Update(ctx, latest)).To(Succeed())

			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(fd)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(fd), latest)).To(Succeed())
			Expect(meta.FindStatusCondition(latest.Status.Conditions, falconv1alpha1.ConditionFailed)).To(BeNil())
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "falcon-node-sensor", Namespace: "fd-node"}, &falconv1alpha1.FalconNodeSensor{})).To(Succeed())
		})

		It("does not block deletion", func() {
			fd := withInline()
			fd.Finalizers = []string{"test.crowdstrike.com/hold"}
			Expect(crdtest.Seed(ctx, k8sClient, fd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, &falconv1alpha1.FalconDeployment{ObjectMeta: metav1.ObjectMeta{Name: fd.Name}})).To(Succeed())
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(fd)})
			Expect(errors.Is(err, reconcile.TerminalError(nil))).To(BeFalse())

			latest := &falconv1alpha1.FalconDeployment{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(fd), latest)).To(Succeed())
			latest.SetFinalizers(nil)
			Expect(k8sClient.Update(ctx, latest)).To(Succeed(), "removing the finalizer from a resource holding unsupported values is allowed")
		})
	})

	_ = corev1.Namespace{}
})
