package controllers

import (
	"context"
	stderrors "errors"
	"fmt"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/crowdstrike/falcon-operator/internal/crdtest"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// These specs hold a FalconAdmission that still sets credential fields the API now rejects, as one stored by an earlier
// release does. The API server cannot create one, so crdtest.Seed does.
var _ = Describe("FalconAdmission with fields that are no longer supported", func() {
	const (
		clientSecret = "inline-client-secret-value"
		token        = "0123abcd"
		want         = "spec.falcon_api.client_id, spec.falcon_api.client_secret, spec.falcon.provisioning_token are no longer supported; use falconSecret instead. Remove the fields to resume reconciliation."
	)
	ctx := context.Background()
	cid := "1234567890ABCDEF1234567890ABCDEF-12"

	var (
		counter    int
		name       string
		namespace  string
		key        types.NamespacedName
		reconciler *FalconAdmissionReconciler
		recorder   *events.FakeRecorder
	)

	newAdmission := func() *falconv1alpha1.FalconAdmission {
		return &falconv1alpha1.FalconAdmission{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: falconv1alpha1.FalconAdmissionSpec{
				Falcon:           falconv1alpha1.FalconSensor{CID: &cid},
				InstallNamespace: namespace,
				Image:            "example.com/image:test",
				Registry:         falconv1alpha1.RegistrySpec{Type: "crowdstrike"},
			},
		}
	}

	withInlineValues := func(fa *falconv1alpha1.FalconAdmission) *falconv1alpha1.FalconAdmission {
		fa.Spec.FalconAPI = &falconv1alpha1.FalconAPI{ClientId: "inline-client-id", ClientSecret: clientSecret}
		fa.Spec.Falcon.PToken = token
		return fa
	}

	failedCondition := func() *metav1.Condition {
		stored := &falconv1alpha1.FalconAdmission{}
		ExpectWithOffset(1, k8sReader.Get(ctx, key, stored)).To(Succeed())
		return meta.FindStatusCondition(stored.Status.Conditions, falconv1alpha1.ConditionFailed)
	}

	BeforeEach(func() {
		counter++
		name = fmt.Sprintf("deprecated-fields-kac-%d", counter)
		namespace = fmt.Sprintf("falcon-kac-deprecated-%d", counter)
		key = types.NamespacedName{Name: name, Namespace: namespace}
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())

		recorder = events.NewFakeRecorder(10)
		reconciler = &FalconAdmissionReconciler{Client: k8sClient, Reader: k8sReader, Scheme: k8sClient.Scheme(), Recorder: recorder}
	})

	AfterEach(func() {
		_ = k8sClient.Delete(ctx, &falconv1alpha1.FalconAdmission{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}})
	})

	It("stops with a terminal error, a Failed condition and a Warning event, and creates no workload", func() {
		Expect(crdtest.Seed(ctx, k8sClient, withInlineValues(newAdmission()))).To(Succeed())

		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})

		Expect(err).To(HaveOccurred())
		Expect(stderrors.Is(err, reconcile.TerminalError(nil))).To(BeTrue(), "the error must be terminal so it is not retried with backoff: %v", err)
		Expect(err.Error()).To(ContainSubstring(want))
		Expect(err.Error()).NotTo(ContainSubstring(clientSecret))
		Expect(err.Error()).NotTo(ContainSubstring(token))

		cond := failedCondition()
		Expect(cond).NotTo(BeNil())
		Expect(cond.Status).To(Equal(metav1.ConditionFalse))
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonDeprecatedField))
		Expect(cond.Message).To(Equal(want))

		Expect(recorder.Events).To(HaveLen(1))
		Expect(<-recorder.Events).To(Equal("Warning DeprecatedFieldSet " + want))

		By("Leaving the cluster untouched")
		deployments := &appsv1.DeploymentList{}
		Expect(k8sReader.List(ctx, deployments, client.InNamespace(namespace))).To(Succeed())
		Expect(deployments.Items).To(BeEmpty())
		configMaps := &corev1.ConfigMapList{}
		Expect(k8sReader.List(ctx, configMaps, client.InNamespace(namespace))).To(Succeed())
		Expect(configMaps.Items).To(BeEmpty())
	})

	It("keeps returning the error, but emits the event once per generation", func() {
		Expect(crdtest.Seed(ctx, k8sClient, withInlineValues(newAdmission()))).To(Succeed())

		for range 3 {
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(stderrors.Is(err, reconcile.TerminalError(nil))).To(BeTrue())
		}

		Expect(recorder.Events).To(HaveLen(1))
	})

	It("reconciles normally once the fields are removed, and clears the condition", func() {
		fa := newAdmission()
		fa.Spec.Falcon.PToken = token
		Expect(crdtest.Seed(ctx, k8sClient, fa)).To(Succeed())
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).To(HaveOccurred())
		Expect(failedCondition()).NotTo(BeNil())

		By("Removing the field")
		cr := &falconv1alpha1.FalconAdmission{}
		Expect(k8sClient.Get(ctx, key, cr)).To(Succeed())
		cr.Spec.Falcon.PToken = ""
		Expect(k8sClient.Update(ctx, cr)).To(Succeed())

		_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})

		Expect(err).NotTo(HaveOccurred())
		Expect(failedCondition()).To(BeNil(), "the deprecation condition must not outlive the field")
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, &appsv1.Deployment{})).To(Succeed(), "the reconcile must have gone on to create the workload")
	})

	It("does not report a FalconAdmission that is owned by a FalconDeployment", func() {
		fa := withInlineValues(newAdmission())
		fa.OwnerReferences = []metav1.OwnerReference{{
			APIVersion:         falconv1alpha1.GroupVersion.String(),
			Kind:               "FalconDeployment",
			Name:               "deployment",
			UID:                "5b0b6b43-0b0f-4f4e-9d2c-2f3d4b6f6a11",
			Controller:         ptr.To(true),
			BlockOwnerDeletion: ptr.To(true),
		}}
		Expect(crdtest.Seed(ctx, k8sClient, fa)).To(Succeed())

		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})

		Expect(stderrors.Is(err, reconcile.TerminalError(nil))).To(BeFalse(), "the owner reports its own spec: %v", err)
		Expect(recorder.Events).To(BeEmpty())
		Expect(failedCondition()).To(BeNil())
	})
})
