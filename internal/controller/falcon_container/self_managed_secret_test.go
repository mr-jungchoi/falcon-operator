package falcon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/crowdstrike/falcon-operator/internal/controller/common/sensorversion"
	"github.com/crowdstrike/falcon-operator/internal/crdtest"
	"github.com/crowdstrike/falcon-operator/pkg/common"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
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
	fcClientID     = "fc-client-id-value"
	fcClientSecret = "fc-client-secret-value"
	fcToken        = "1a2b3c4d"
)

var _ = Describe("FalconContainer with a self-managed falconSecret", func() {
	const secretName = "falcon-creds"

	var (
		ctx        = context.Background()
		cid        = "1234567890ABCDEF1234567890ABCDEF-12"
		image      = "example.com/image:test"
		ns         string
		counter    int
		key        types.NamespacedName
		reconciler *FalconContainerReconciler
		recorder   *events.FakeRecorder
		stop       func()
	)

	newCR := func(fs falconv1alpha1.FalconSecret) *falconv1alpha1.FalconContainer {
		return &falconv1alpha1.FalconContainer{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("fc-self-managed-%d", counter)},
			Spec: falconv1alpha1.FalconContainerSpec{
				InstallNamespace: ns,
				Falcon:           falconv1alpha1.FalconSensor{CID: &cid},
				Image:            &image,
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
		return map[string]string{"falcon-client-id": fcClientID, "falcon-client-secret": fcClientSecret, "falcon-provisioning-token": fcToken, "falcon-cid": cid}
	}
	reconcileN := func(n int) {
		for range n {
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			ExpectWithOffset(1, err).NotTo(HaveOccurred())
		}
	}
	getDep := func() *appsv1.Deployment {
		d := &appsv1.Deployment{}
		ExpectWithOffset(1, k8sReader.Get(ctx, types.NamespacedName{Name: "falcon-sidecar-injector", Namespace: ns}, d)).To(Succeed())
		return d
	}
	failed := func() *metav1.Condition {
		cr := &falconv1alpha1.FalconContainer{}
		ExpectWithOffset(1, k8sReader.Get(ctx, key, cr)).To(Succeed())
		return meta.FindStatusCondition(cr.Status.Conditions, falconv1alpha1.ConditionFailed)
	}
	tokenEnv := func(d *appsv1.Deployment) *corev1.EnvVar {
		for _, e := range d.Spec.Template.Spec.Containers[0].Env {
			if e.Name == "FALCONCTL_OPT_PROVISIONING_TOKEN" {
				return &e
			}
		}
		return nil
	}
	injectorConfig := func() map[string]string {
		cm := &corev1.ConfigMap{}
		ExpectWithOffset(1, k8sReader.Get(ctx, types.NamespacedName{Name: "falcon-sidecar-injector-config", Namespace: ns}, cm)).To(Succeed())
		return cm.Data
	}

	BeforeEach(func() {
		counter++
		ns = fmt.Sprintf("fc-self-managed-%d", counter)
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
		tracker, cancel := sensorversion.NewTestTracker()
		stop = cancel
		recorder = events.NewFakeRecorder(20)
		reconciler = &FalconContainerReconciler{Client: k8sClient, Reader: k8sReader, Scheme: k8sClient.Scheme(), Recorder: recorder, tracker: tracker}
		key = types.NamespacedName{Name: fmt.Sprintf("fc-self-managed-%d", counter)}
	})

	AfterEach(func() {
		stop()
		cr := &falconv1alpha1.FalconContainer{}
		if err := k8sClient.Get(ctx, key, cr); err == nil {
			_ = k8sClient.Delete(ctx, cr)
		}
		_ = k8sClient.Delete(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: injectorClusterRoleBindingName}})
		_ = k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	})

	It("reads the provisioning token from the user Secret and keeps credentials out of the ConfigMap", func() {
		// Catches: the token still in the injector ConfigMap, which injected sidecars would receive.
		createSecret(full())
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		reconcileN(5)

		env := tokenEnv(getDep())
		Expect(env).NotTo(BeNil())
		Expect(env.Value).To(BeEmpty())
		Expect(env.ValueFrom.SecretKeyRef.Name).To(Equal(secretName))
		Expect(env.ValueFrom.SecretKeyRef.Key).To(Equal("falcon-provisioning-token"))
		Expect(*env.ValueFrom.SecretKeyRef.Optional).To(BeTrue())

		stored := &corev1.Secret{}
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: secretName, Namespace: ns}, stored)).To(Succeed())
		Expect(getDep().Spec.Template.Annotations).To(HaveKeyWithValue(common.FalconSecretVersionAnnotation, stored.ResourceVersion))

		data := injectorConfig()
		Expect(data).NotTo(HaveKey("FALCONCTL_OPT_PROVISIONING_TOKEN"))
		for _, v := range data {
			Expect(v).NotTo(Or(Equal(fcToken), Equal(fcClientSecret), Equal(fcClientID)))
		}
	})

	It("drops FALCONCTL_OPT_PROVISIONING_TOKEN from additionalEnvironmentVariables and says why", func() {
		// Catches: the token reaching the ConfigMap through the free-form additional environment variables.
		createSecret(full())
		cr := newCR(enabled)
		extra := map[string]string{"falconctl_opt_provisioning_token": "ffff0000", "SOME_OTHER": "kept"}
		cr.Spec.Injector.AdditionalEnvironmentVariables = &extra
		Expect(k8sClient.Create(ctx, cr)).To(Succeed())
		reconcileN(5)

		data := injectorConfig()
		Expect(data).NotTo(HaveKey("FALCONCTL_OPT_PROVISIONING_TOKEN"))
		Expect(data).To(HaveKeyWithValue("SOME_OTHER", "kept"))
		for _, v := range data {
			Expect(v).NotTo(Equal("ffff0000"))
		}
		var found bool
		for len(recorder.Events) > 0 {
			if e := <-recorder.Events; contains(e, "falconSecret") && contains(e, "additionalEnvironmentVariables") {
				found = true
			}
		}
		Expect(found).To(BeTrue(), "a Warning event tells the user to use falconSecret instead")
	})

	It("rolls the injector when the Secret changes and not otherwise", func() {
		createSecret(full())
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		reconcileN(5)
		before := getDep().Spec.Template.Annotations[common.FalconSecretVersionAnnotation]
		Expect(before).NotTo(BeEmpty())
		gen := getDep().Generation
		reconcileN(2)
		Expect(getDep().Generation).To(Equal(gen))

		stored := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: secretName, Namespace: ns}, stored)).To(Succeed())
		stored.Data["falcon-provisioning-token"] = []byte("ffff0000")
		Expect(k8sClient.Update(ctx, stored)).To(Succeed())
		reconcileN(2)
		after := getDep().Spec.Template.Annotations[common.FalconSecretVersionAnnotation]
		Expect(after).To(Equal(stored.ResourceVersion))
		Expect(after).NotTo(Equal(before))
	})

	It("updates an injector Deployment that an older operator created, in place", func() {
		// Catches: the update path comparing only container zero's image and ports, never its env.
		createSecret(full())
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		reconcileN(5)
		dep := getDep()
		var kept []corev1.EnvVar
		for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
			if e.Name != "FALCONCTL_OPT_PROVISIONING_TOKEN" {
				kept = append(kept, e)
			}
		}
		dep.Spec.Template.Spec.Containers[0].Env = kept
		delete(dep.Spec.Template.Annotations, common.FalconSecretVersionAnnotation)
		Expect(k8sClient.Update(ctx, dep)).To(Succeed())
		cm := &corev1.ConfigMap{}
		Expect(k8sReader.Get(ctx, types.NamespacedName{Name: "falcon-sidecar-injector-config", Namespace: ns}, cm)).To(Succeed())
		cm.Data["FALCONCTL_OPT_PROVISIONING_TOKEN"] = fcToken
		Expect(k8sClient.Update(ctx, cm)).To(Succeed())

		reconcileN(3)

		Expect(tokenEnv(getDep())).NotTo(BeNil())
		Expect(getDep().Spec.Template.Annotations).To(HaveKey(common.FalconSecretVersionAnnotation))
		Expect(injectorConfig()).NotTo(HaveKey("FALCONCTL_OPT_PROVISIONING_TOKEN"))
	})

	It("waits, without creating the injector, when the Secret does not exist", func() {
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		reconcileN(2)
		Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: "falcon-sidecar-injector", Namespace: ns}, &appsv1.Deployment{}))).To(BeTrue())
		cond := failed()
		Expect(cond).NotTo(BeNil())
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonFalconSecretNotFound))
		createSecret(full())
		reconcileN(5)
		Expect(getDep()).NotTo(BeNil())
		Expect(failed()).To(BeNil())
	})

	It("reports a falconSecret.namespace other than installNamespace", func() {
		fs := enabled
		fs.Namespace = "elsewhere"
		Expect(crdtest.Seed(ctx, k8sClient, newCR(fs))).To(Succeed())
		reconcileN(1)
		cond := failed()
		Expect(cond.Reason).To(Equal(falconv1alpha1.ReasonFalconSecretNamespace))
		Expect(cond.Message).To(And(ContainSubstring("elsewhere"), ContainSubstring(ns)))
	})

	It("never stores a credential on the FalconContainer", func() {
		createSecret(full())
		Expect(k8sClient.Create(ctx, newCR(enabled))).To(Succeed())
		reconcileN(5)
		stored := &falconv1alpha1.FalconContainer{}
		Expect(k8sReader.Get(ctx, key, stored)).To(Succeed())
		raw, err := json.Marshal(stored)
		Expect(err).NotTo(HaveOccurred())
		for _, v := range []string{fcClientID, fcClientSecret, fcToken} {
			Expect(string(raw)).NotTo(ContainSubstring(v))
		}
	})

	Context("when the resource still sets credential fields", func() {
		withInline := func() *falconv1alpha1.FalconContainer {
			cr := newCR(falconv1alpha1.FalconSecret{})
			cr.Spec.FalconAPI = &falconv1alpha1.FalconAPI{ClientId: "inline-id-value", ClientSecret: "inline-secret-value"}
			cr.Spec.Falcon.PToken = "0123abcd"
			cr.Spec.Injector.AITap.AidrCollectorApiToken = "inline-aidr-value"
			return cr
		}

		It("stops with a terminal error naming every field, and creates nothing", func() {
			Expect(crdtest.Seed(ctx, k8sClient, withInline())).To(Succeed())
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(errors.Is(err, reconcile.TerminalError(nil))).To(BeTrue())
			for _, f := range []string{"spec.falcon_api.client_id", "spec.falcon_api.client_secret", "spec.falcon.provisioning_token", "spec.injector.aitap.aidrCollectorApiToken"} {
				Expect(err.Error()).To(ContainSubstring(f))
			}
			Expect(err.Error()).To(ContainSubstring("useExistingSecret"))
			for _, v := range []string{"inline-secret-value", "inline-aidr-value", "0123abcd"} {
				Expect(err.Error()).NotTo(ContainSubstring(v))
			}
			Expect(failed().Reason).To(Equal(falconv1alpha1.ReasonUnsupportedField))
			Expect(recorder.Events).To(HaveLen(1))
			Expect(apierrors.IsNotFound(k8sReader.Get(ctx, types.NamespacedName{Name: "falcon-sidecar-injector", Namespace: ns}, &appsv1.Deployment{}))).To(BeTrue())
		})

		It("resumes, and clears the condition, once the fields are removed", func() {
			Expect(crdtest.Seed(ctx, k8sClient, withInline())).To(Succeed())
			_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).To(HaveOccurred())
			createSecret(full())
			cr := &falconv1alpha1.FalconContainer{}
			Expect(k8sClient.Get(ctx, key, cr)).To(Succeed())
			cr.Spec.FalconAPI = nil
			cr.Spec.Falcon.PToken = ""
			cr.Spec.Injector.AITap.AidrCollectorApiToken = ""
			cr.Spec.FalconSecret = enabled
			Expect(k8sClient.Update(ctx, cr)).To(Succeed())
			reconcileN(5)
			Expect(failed()).To(BeNil())
			Expect(getDep()).NotTo(BeNil())
		})
	})
})

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
