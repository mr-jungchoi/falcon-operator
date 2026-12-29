package controllers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/crowdstrike/falcon-operator/internal/crdtest"
	"github.com/crowdstrike/falcon-operator/pkg/common"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	arv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const (
	amClientID     = "adm-client-id-value"
	amClientSecret = "adm-client-secret-value"
	amToken        = "1a2b3c4d"
)

var _ = Describe("FalconAdmission with a self-managed falconSecret", func() {
	const crName = "adm-self-managed"
	const secretName = "falcon-creds"

	var (
		ctx        = context.Background()
		cid        = "1234567890ABCDEF1234567890ABCDEF-12"
		ns         string
		counter    int
		key        types.NamespacedName
		reconciler *FalconAdmissionReconciler
		recorder   *events.FakeRecorder
	)

	newCR := func(fs falconv1alpha1.FalconSecret) *falconv1alpha1.FalconAdmission {
		return &falconv1alpha1.FalconAdmission{
			ObjectMeta: metav1.ObjectMeta{Name: crName + fmt.Sprint(counter), Namespace: ns},
			Spec: falconv1alpha1.FalconAdmissionSpec{
				Falcon:           falconv1alpha1.FalconSensor{CID: &cid},
				InstallNamespace: ns,
				Image:            "example.com/image:test",
				Registry:         falconv1alpha1.RegistrySpec{Type: "crowdstrike"},
				FalconSecret:     fs,
			},
		}
	}
	enabled := falconv1alpha1.FalconSecret{Enabled: true, SecretName: secretName}
	createSecret := func(data map[string]string) {
		ExpectWithOffset(1, k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: ns}, StringData: data})).To(Succeed())
	}
	full := func() map[string]string {
		return map[string]string{"falcon-client-id": amClientID, "falcon-client-secret": amClientSecret, "falcon-provisioning-token": amToken, "falcon-cid": cid}
	}
	reconcileN := func(n int) {
		for range n {
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
		}
	}
	getDep := func() *appsv1.Deployment {
		d := &appsv1.Deployment{}
		ExpectWithOffset(1, k8sReader.Get(ctx, types.NamespacedName{Name: key.Name, Namespace: ns}, d)).To(Succeed())
		return d
	}
	failed := func() *metav1.Condition {
		cr := &falconv1alpha1.FalconAdmission{}
		ExpectWithOffset(1, k8sReader.Get(ctx, key, cr)).To(Succeed())
		return meta.FindStatusCondition(cr.Status.Conditions, falconv1alpha1.ConditionFailed)
	}
	tokenRef := func(c corev1.Container) *corev1.SecretKeySelector {
		for _, e := range c.Env {
			if e.Name == "FALCONCTL_OPT_PROVISIONING_TOKEN" && e.ValueFrom != nil {
				return e.ValueFrom.SecretKeyRef
			}
		}
		return nil
	}
	// The Deployment is created, and left alone for a few seconds after creation; age it by reconciling after a pause.
	settle := func() {
		reconcileN(1)
		time.Sleep(6 * time.Second)
		reconcileN(2)
	}

	BeforeEach(func() {
		counter++
		ns = fmt.Sprintf("adm-self-managed-%d", counter)
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
		recorder = events.NewFakeRecorder(20)
		reconciler = &FalconAdmissionReconciler{Client: k8sClient, Reader: k8sReader, Scheme: k8sClient.Scheme(), Recorder: recorder}
		key = types.NamespacedName{Name: crName + fmt.Sprint(counter), Namespace: ns}
	})

	AfterEach(func() {
		cr := &falconv1alpha1.FalconAdmission{}
		if err := k8sClient.Get(ctx, key, cr); err == nil {
			_ = k8sClient.Delete(ctx, cr)
		}
		_ = k8sClient.Delete(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: admissionClusterRoleBindingName}})
		_ = k8sClient.Delete(ctx, &arv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: common.FalconAdmissionValidatingWebhookName}})
		_ = k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	})

	It("passes the provisioning token to every container from the user Secret and keeps credentials out of the ConfigMap", func() {
		// Catches: the token staying in the ConfigMap, or a container (client, kac, watcher) missing the reference.
		createSecret(full())
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		reconcileN(2)

		dep := getDep()
		Expect(dep.Spec.Template.Spec.Containers).NotTo(BeEmpty())
		for _, c := range dep.Spec.Template.Spec.Containers {
			ref := tokenRef(c)
			Expect(ref).NotTo(BeNil(), c.Name)
			Expect(ref.Name).To(Equal(secretName))
			Expect(ref.Key).To(Equal("falcon-provisioning-token"))
			Expect(*ref.Optional).To(BeTrue())
		}
		stored := &corev1.Secret{}
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: secretName, Namespace: ns}, stored)).To(Succeed())
		Expect(dep.Spec.Template.Annotations).To(HaveKeyWithValue(common.FalconSecretVersionAnnotation, stored.ResourceVersion))

		cm := &corev1.ConfigMap{}
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name + "-config", Namespace: ns}, cm)).To(Succeed())
		Expect(cm.Data).NotTo(HaveKey("FALCONCTL_OPT_PROVISIONING_TOKEN"))
		for _, v := range cm.Data {
			Expect(v).NotTo(Or(Equal(amToken), Equal(amClientSecret), Equal(amClientID)))
		}
	})

	It("rolls the Deployment when the Secret changes, and leaves it alone otherwise", func() {
		createSecret(full())
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		settle()
		before := getDep().Spec.Template.Annotations[common.FalconSecretVersionAnnotation]
		Expect(before).NotTo(BeEmpty())
		gen := getDep().Generation
		reconcileN(2)
		Expect(getDep().Generation).To(Equal(gen), "an unchanged Secret must not change the Deployment")

		stored := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: secretName, Namespace: ns}, stored)).To(Succeed())
		stored.Data["falcon-provisioning-token"] = []byte("ffff0000")
		Expect(k8sClient.Update(ctx, stored)).To(Succeed())
		reconcileN(2)
		after := getDep().Spec.Template.Annotations[common.FalconSecretVersionAnnotation]
		Expect(after).To(Equal(stored.ResourceVersion))
		Expect(after).NotTo(Equal(before))
	})

	It("updates a Deployment that an older operator created, in place", func() {
		// Catches: an update path that never compares env and annotations, leaving the token in the ConfigMap only.
		createSecret(full())
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		settle()
		dep := getDep()
		for i := range dep.Spec.Template.Spec.Containers {
			c := &dep.Spec.Template.Spec.Containers[i]
			var kept []corev1.EnvVar
			for _, e := range c.Env {
				if e.Name != "FALCONCTL_OPT_PROVISIONING_TOKEN" {
					kept = append(kept, e)
				}
			}
			c.Env = kept
		}
		delete(dep.Spec.Template.Annotations, common.FalconSecretVersionAnnotation)
		Expect(k8sClient.Update(ctx, dep)).To(Succeed())
		cm := &corev1.ConfigMap{}
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name + "-config", Namespace: ns}, cm)).To(Succeed())
		cm.Data["FALCONCTL_OPT_PROVISIONING_TOKEN"] = amToken
		Expect(k8sClient.Update(ctx, cm)).To(Succeed())

		reconcileN(3)

		for _, c := range getDep().Spec.Template.Spec.Containers {
			Expect(tokenRef(c)).NotTo(BeNil(), c.Name)
		}
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name + "-config", Namespace: ns}, cm)).To(Succeed())
		Expect(cm.Data).NotTo(HaveKey("FALCONCTL_OPT_PROVISIONING_TOKEN"))
	})

	It("waits, without creating the Deployment, when the Secret does not exist", func() {
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		reconcileN(2)
		Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name, Namespace: ns}, &appsv1.Deployment{}))).To(BeTrue())
		cond := failed()
		Expect(cond).NotTo(BeNil())
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonFalconSecretNotFound))
		Expect(cond.Message).To(ContainSubstring(secretName))
		Expect(recorder.Events).To(HaveLen(1))

		createSecret(full())
		reconcileN(2)
		Expect(getDep()).NotTo(BeNil())
		Expect(failed()).To(BeNil())
	})

	It("reports a falconSecret.namespace other than installNamespace", func() {
		fs := enabled
		fs.Namespace = "elsewhere"
		Expect(crdtest.Seed(ctx, k8sClient, newCR(fs))).To(Succeed())
		reconcileN(1)
		cond := failed()
		Expect(cond).NotTo(BeNil())
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonFalconSecretNamespace))
		Expect(cond.Message).To(And(ContainSubstring("elsewhere"), ContainSubstring(ns)))
	})

	It("never stores a credential on the FalconAdmission", func() {
		createSecret(full())
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		settle()
		stored := &falconv1alpha1.FalconAdmission{}
		Expect(k8sReader.Get(ctx, key, stored)).To(Succeed())
		raw, err := json.Marshal(stored)
		Expect(err).NotTo(HaveOccurred())
		for _, v := range []string{amClientID, amClientSecret, amToken} {
			Expect(string(raw)).NotTo(ContainSubstring(v))
		}
	})

	Context("when the resource still sets credential fields", func() {
		withInline := func() *falconv1alpha1.FalconAdmission {
			cr := newCR(falconv1alpha1.FalconSecret{})
			cr.Spec.FalconAPI = &falconv1alpha1.FalconAPI{ClientId: "inline-id-value", ClientSecret: "inline-secret-value"}
			cr.Spec.Falcon.PToken = "0123abcd"
			return cr
		}

		It("stops with a terminal error, a condition and one event, and creates nothing", func() {
			Expect(crdtest.Seed(ctx, k8sClient, withInline())).To(Succeed())
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(errors.Is(err, reconcile.TerminalError(nil))).To(BeTrue())
			Expect(err.Error()).To(ContainSubstring("spec.falcon_api.client_id is no longer supported"))
			Expect(err.Error()).NotTo(ContainSubstring("inline-secret-value"))
			cond := failed()
			Expect(cond).NotTo(BeNil())
			Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonUnsupportedField))
			Expect(recorder.Events).To(HaveLen(1))
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).To(HaveOccurred())
			Expect(recorder.Events).To(HaveLen(1), "one event per generation")
			Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name, Namespace: ns}, &appsv1.Deployment{}))).To(BeTrue())
			Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: key.Name + "-config", Namespace: ns}, &corev1.ConfigMap{}))).To(BeTrue())
		})

		It("resumes, and clears the condition, once the fields are removed", func() {
			Expect(crdtest.Seed(ctx, k8sClient, withInline())).To(Succeed())
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).To(HaveOccurred())
			createSecret(full())
			cr := &falconv1alpha1.FalconAdmission{}
			Expect(k8sClient.Get(ctx, key, cr)).To(Succeed())
			cr.Spec.FalconAPI = nil
			cr.Spec.Falcon.PToken = ""
			cr.Spec.FalconSecret = enabled
			Expect(k8sClient.Update(ctx, cr)).To(Succeed())
			reconcileN(2)
			Expect(failed()).To(BeNil())
			Expect(getDep()).NotTo(BeNil())
		})

		It("is not reported when a FalconDeployment owns it", func() {
			cr := withInline()
			yes := true
			cr.OwnerReferences = []metav1.OwnerReference{{APIVersion: falconv1alpha1.GroupVersion.String(), Kind: "FalconDeployment",
				Name: "fd", UID: "11111111-1111-1111-1111-111111111111", Controller: &yes}}
			Expect(crdtest.Seed(ctx, k8sClient, cr)).To(Succeed())
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(errors.Is(err, reconcile.TerminalError(nil))).To(BeFalse())
			Expect(recorder.Events).To(BeEmpty())
		})
	})
})
