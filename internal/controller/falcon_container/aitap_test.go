package falcon

import (
	"context"
	"fmt"

	falconv1alpha1 "github.com/crowdstrike/falcon-operator/api/falcon/v1alpha1"
	"github.com/crowdstrike/falcon-operator/internal/controller/common/sensorversion"
	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

var _ = Describe("FalconContainer AITap reconciliation", func() {
	Context("AI-DR Secret supplied by the user", func() {
		const SidecarSensorNamespace = "falcon-aitap-test"
		namespaceCounter := 0
		var testNamespace corev1.Namespace
		var ctx context.Context

		containerImage := "example.com/image:test"
		falconCID := "1234567890ABCDEF1234567890ABCDEF-12"

		newReconciler := func() (*FalconContainerReconciler, func()) {
			tracker, cancel := sensorversion.NewTestTracker()
			return &FalconContainerReconciler{Client: k8sClient, Reader: k8sReader, Scheme: k8sClient.Scheme(), tracker: tracker}, cancel
		}

		BeforeEach(func() {
			ctx = context.Background()
			namespaceCounter += 1
			currentNamespaceString := fmt.Sprintf("%s-%d", SidecarSensorNamespace, namespaceCounter)
			testNamespace = corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: currentNamespaceString}}
			Expect(k8sClient.Create(ctx, &testNamespace)).To(Succeed())
		})

		AfterEach(func() {
			_ = k8sClient.Delete(ctx, &testNamespace)
		})

		It("never creates or copies an AI-DR Secret", func() {
			// Catches: the operator copying a credential into customer namespaces, which it no longer does.
			app := corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("aitap-app-%d", namespaceCounter)}}
			Expect(k8sClient.Create(ctx, &app)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, &app) })

			fc := &falconv1alpha1.FalconContainer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-fc", Namespace: testNamespace.Name},
				Spec: falconv1alpha1.FalconContainerSpec{
					InstallNamespace: testNamespace.Name,
					Injector: falconv1alpha1.FalconContainerInjectorSpec{
						AITap: falconv1alpha1.AITapSpec{
							AidrSecretName:          "externally-managed-secret",
							AidrCollectorBaseApiUrl: "https://api.example.com",
							Namespaces:              []string{app.Name},
							UseExistingSecret:       true,
						},
					},
				},
			}
			r, cancel := newReconciler()
			defer cancel()

			missing, err := r.reconcileAITapSecrets(ctx, logr.Discard(), fc)
			Expect(err).ToNot(HaveOccurred())
			Expect(missing).To(Equal([]string{app.Name}), "the namespace without the user's Secret is reported by name")

			err = k8sClient.Get(ctx, types.NamespacedName{Name: "externally-managed-secret", Namespace: app.Name}, &corev1.Secret{})
			Expect(errors.IsNotFound(err)).To(BeTrue(), "the operator creates nothing")
		})

		It("reports no missing namespace once the user created the Secret everywhere", func() {
			app := corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("aitap-ready-%d", namespaceCounter)}}
			Expect(k8sClient.Create(ctx, &app)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, &app) })
			Expect(k8sClient.Create(ctx, &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "aidr", Namespace: app.Name},
				StringData: map[string]string{".collector-aidr-token": "fake-token-value"},
			})).To(Succeed())

			fc := &falconv1alpha1.FalconContainer{
				Spec: falconv1alpha1.FalconContainerSpec{
					InstallNamespace: testNamespace.Name,
					Injector: falconv1alpha1.FalconContainerInjectorSpec{
						AITap: falconv1alpha1.AITapSpec{
							AidrSecretName: "aidr", AidrCollectorBaseApiUrl: "https://api.example.com",
							Namespaces: []string{app.Name}, UseExistingSecret: true,
						},
					},
				},
			}
			r, cancel := newReconciler()
			defer cancel()
			missing, err := r.reconcileAITapSecrets(ctx, logr.Discard(), fc)
			Expect(err).ToNot(HaveOccurred())
			Expect(missing).To(BeEmpty())
		})

		It("does nothing when AITap is not configured", func() {
			fc := &falconv1alpha1.FalconContainer{Spec: falconv1alpha1.FalconContainerSpec{InstallNamespace: testNamespace.Name}}
			r, cancel := newReconciler()
			defer cancel()
			missing, err := r.reconcileAITapSecrets(ctx, logr.Discard(), fc)
			Expect(err).ToNot(HaveOccurred())
			Expect(missing).To(BeEmpty())
		})

		It("configures the injector with the name of the user's Secret, not a value", func() {
			listenPort := int32(4433)
			fc := &falconv1alpha1.FalconContainer{
				ObjectMeta: metav1.ObjectMeta{Name: "test-fc-external", Namespace: testNamespace.Name},
				Spec: falconv1alpha1.FalconContainerSpec{
					InstallNamespace: testNamespace.Name,
					Falcon:           falconv1alpha1.FalconSensor{CID: &falconCID},
					Image:            &containerImage,
					Registry:         falconv1alpha1.RegistrySpec{Type: "crowdstrike"},
					Injector: falconv1alpha1.FalconContainerInjectorSpec{
						ListenPort: &listenPort,
						AITap: falconv1alpha1.AITapSpec{
							AidrSecretName:          "my-external-secret",
							AidrCollectorBaseApiUrl: "https://api.example.com",
							Namespaces:              []string{"ns1", "ns2", "ns3"},
							UseExistingSecret:       true,
						},
					},
				},
			}
			r, cancel := newReconciler()
			defer cancel()
			cm, err := r.newConfigMap(ctx, logr.Discard(), fc, falconCID)
			Expect(err).ToNot(HaveOccurred())
			Expect(cm.Data).To(HaveKeyWithValue("FALCON_AITAP_AIDR_SECRET_NAME", "my-external-secret"))
			Expect(cm.Data).To(HaveKeyWithValue("FALCON_AITAP_AIDR_COLLECTOR_BASE_API_URL", "https://api.example.com"))
			Expect(cm.Data).To(HaveKeyWithValue("FALCON_AITAP_NAMESPACES", "ns1,ns2,ns3"))
		})

		It("does not configure AITap for a token alone, which is no longer supported", func() {
			// Catches: an inline token still switching AITap on and pointing the injector at a Secret nobody created.
			listenPort := int32(4433)
			fc := &falconv1alpha1.FalconContainer{
				ObjectMeta: metav1.ObjectMeta{Name: "token-only", Namespace: testNamespace.Name},
				Spec: falconv1alpha1.FalconContainerSpec{
					InstallNamespace: testNamespace.Name,
					Falcon:           falconv1alpha1.FalconSensor{CID: &falconCID},
					Image:            &containerImage,
					Registry:         falconv1alpha1.RegistrySpec{Type: "crowdstrike"},
					Injector: falconv1alpha1.FalconContainerInjectorSpec{
						ListenPort: &listenPort,
						AITap:      falconv1alpha1.AITapSpec{AidrCollectorApiToken: "fake-token-value"},
					},
				},
			}
			r, cancel := newReconciler()
			defer cancel()
			cm, err := r.newConfigMap(ctx, logr.Discard(), fc, falconCID)
			Expect(err).ToNot(HaveOccurred())
			Expect(cm.Data).NotTo(HaveKey("FALCON_AITAP_AIDR_SECRET_NAME"))
			for _, v := range cm.Data {
				Expect(v).NotTo(Equal("fake-token-value"))
			}
		})

		It("returns validation errors for invalid AITap configs", func() {
			cases := []struct {
				name        string
				aitap       falconv1alpha1.AITapSpec
				expectedMsg string
			}{
				{
					name: "namespaces and allNamespaces both set",
					aitap: falconv1alpha1.AITapSpec{
						AidrSecretName: "s", UseExistingSecret: true,
						AidrCollectorBaseApiUrl: "https://api.example.com",
						Namespaces:              []string{"app1"},
						AllNamespaces:           true,
					},
					expectedMsg: "'namespaces' and 'allNamespaces' cannot both be set",
				},
				{
					name: "aidrCollectorBaseApiUrl missing with namespaces set",
					aitap: falconv1alpha1.AITapSpec{
						AidrSecretName: "s", UseExistingSecret: true,
						Namespaces: []string{"app1"},
					},
					expectedMsg: "'aidrCollectorBaseApiUrl' is required",
				},
				{
					name: "useExistingSecret false with namespaces set",
					aitap: falconv1alpha1.AITapSpec{
						AidrCollectorBaseApiUrl: "https://api.example.com",
						Namespaces:              []string{"app1"},
					},
					expectedMsg: "'useExistingSecret' with 'aidrSecretName' is required",
				},
				{
					name: "useExistingSecret true but aidrSecretName empty",
					aitap: falconv1alpha1.AITapSpec{
						AidrCollectorBaseApiUrl: "https://api.example.com",
						Namespaces:              []string{"app1"},
						UseExistingSecret:       true,
					},
					expectedMsg: "'aidrSecretName' is required when 'useExistingSecret' is true",
				},
			}
			r, cancel := newReconciler()
			defer cancel()
			for _, tc := range cases {
				fc := &falconv1alpha1.FalconContainer{
					Spec: falconv1alpha1.FalconContainerSpec{
						InstallNamespace: testNamespace.Name,
						Injector:         falconv1alpha1.FalconContainerInjectorSpec{AITap: tc.aitap},
					},
				}
				_, err := r.reconcileAITapSecrets(ctx, logr.Discard(), fc)
				Expect(err).To(HaveOccurred(), tc.name)
				Expect(err.Error()).To(ContainSubstring(tc.expectedMsg), tc.name)
			}
		})

		It("excludes the install namespace and reserved namespaces from allNamespaces", func() {
			for _, name := range []string{"falcon-kac", "falcon-iar", "app1", "openshift-monitoring"} {
				ns := corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
				_ = k8sClient.Create(ctx, &ns)
				nsCopy := ns
				defer k8sClient.Delete(ctx, &nsCopy) //nolint:errcheck
			}
			fc := &falconv1alpha1.FalconContainer{
				Spec: falconv1alpha1.FalconContainerSpec{
					InstallNamespace: testNamespace.Name,
					Injector: falconv1alpha1.FalconContainerInjectorSpec{
						AITap: falconv1alpha1.AITapSpec{
							AidrSecretName: "s", UseExistingSecret: true,
							AidrCollectorBaseApiUrl: "https://api.example.com", AllNamespaces: true,
						},
					},
				},
			}
			r, cancel := newReconciler()
			defer cancel()
			namespaces, err := r.getAITapTargetNamespaces(ctx, logr.Discard(), fc)
			Expect(err).ToNot(HaveOccurred())
			Expect(namespaces).NotTo(ContainElement(testNamespace.Name))
			Expect(namespaces).NotTo(ContainElement("falcon-system"))
			Expect(namespaces).NotTo(ContainElement("falcon-kac"))
			Expect(namespaces).NotTo(ContainElement("falcon-iar"))
			Expect(namespaces).NotTo(ContainElement("openshift-monitoring"))
			Expect(namespaces).To(ContainElement("app1"))
		})
	})
})
