// Package crdvalidation tests the CRD validation rules against a real API server. Run it against more than one
// Kubernetes version by pointing KUBEBUILDER_ASSETS at each set of envtest binaries.
package crdvalidation

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-operator/internal/crdtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"
)

const (
	group   = "falcon.crowdstrike.com"
	version = "v1alpha1"
	hold    = "test.crowdstrike.com/hold"

	// Fixed placeholder values: the tests only compare them.
	valueA = "0123abcd"
	valueB = "4567cdef"
)

var (
	cl  client.Client
	env *envtest.Environment
)

func TestMain(m *testing.M) {
	env = &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join("..", "..", "config", "crd", "bases")}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "starting envtest:", err)
		os.Exit(1)
	}
	cl, err = client.New(cfg, client.Options{Scheme: runtime.NewScheme()})
	if err != nil {
		fmt.Fprintln(os.Stderr, "creating client:", err)
		_ = env.Stop()
		os.Exit(1)
	}
	code := m.Run()
	_ = env.Stop()
	os.Exit(code)
}

// field is one credential field a resource no longer accepts.
type field struct {
	kind, plural string
	path         []string
	msg          string
}

func (f field) name() string { return f.kind + "/" + strings.Join(f.path, ".") }
func (f field) gvk() schema.GroupVersionKind {
	return schema.GroupVersionKind{Group: group, Version: version, Kind: f.kind}
}
func (f field) newObj(name string) *unstructured.Unstructured {
	o := &unstructured.Unstructured{}
	o.SetGroupVersionKind(f.gvk())
	o.SetName(name)
	return o
}
func (f field) with(o *unstructured.Unstructured, v string) *unstructured.Unstructured {
	if err := unstructured.SetNestedField(o.Object, v, f.path...); err != nil {
		panic(err)
	}
	return o
}

// echo is a distinctive value for the field that no error from the API server may repeat. The provisioning token has a
// pattern, so its value is hex.
func (f field) echo() string {
	if !f.emptyOK() {
		return "d0d0ec40"
	}
	return "do-not-echo-" + f.path[len(f.path)-1]
}

// sibling is another field in the same object as the credential, with a value the CRD accepts.
func (f field) sibling() (path []string, val string) {
	parent := append([]string{}, f.path[:len(f.path)-1]...)
	switch f.path[len(f.path)-1] {
	case "provisioning_token":
		return append(parent, "trace"), "debug"
	case "aidrCollectorApiToken":
		return append(parent, "aidrCollectorBaseApiUrl"), "https://aidr.example.invalid"
	default:
		return append(parent, "cloud_region"), "us-1"
	}
}

func (f field) value(o *unstructured.Unstructured) (string, bool) {
	v, ok, _ := unstructured.NestedString(o.Object, f.path...)
	return v, ok
}

// emptyOK reports whether the field accepts an empty string: provisioning_token has a pattern that does not.
func (f field) emptyOK() bool { return f.path[len(f.path)-1] != "provisioning_token" }

func fields() []field {
	const (
		idMsg  = "spec.falcon_api.client_id is no longer supported; set falcon-client-id in the falconSecret Secret instead"
		secMsg = "spec.falcon_api.client_secret is no longer supported; set falcon-client-secret in the falconSecret Secret instead"
		tokMsg = "spec.falcon.provisioning_token is no longer supported; set falcon-provisioning-token in the falconSecret Secret instead"
		aidr   = "aidrCollectorApiToken is no longer supported; create the AI-DR Secret yourself and set useExistingSecret with aidrSecretName instead"
	)
	var out []field
	add := func(kind, plural string, section []string, api, sensor, aitap bool) {
		p := func(rest ...string) []string { return append(append([]string{}, section...), rest...) }
		if api {
			out = append(out, field{kind, plural, p("falcon_api", "client_id"), idMsg}, field{kind, plural, p("falcon_api", "client_secret"), secMsg})
		}
		if sensor {
			out = append(out, field{kind, plural, p("falcon", "provisioning_token"), tokMsg})
		}
		if aitap {
			out = append(out, field{kind, plural, p("injector", "aitap", "aidrCollectorApiToken"), aidr})
		}
	}
	add("FalconNodeSensor", "falconnodesensors", []string{"spec"}, true, true, false)
	add("FalconAdmission", "falconadmissions", []string{"spec"}, true, true, false)
	add("FalconContainer", "falconcontainers", []string{"spec"}, true, true, true)
	add("FalconImageAnalyzer", "falconimageanalyzers", []string{"spec"}, true, false, false)
	fd := func(s ...string) []string { return append([]string{"spec"}, s...) }
	add("FalconDeployment", "falcondeployments", fd(), true, false, false)
	add("FalconDeployment", "falcondeployments", fd("falconAdmission"), true, true, false)
	add("FalconDeployment", "falcondeployments", fd("falconNodeSensor"), true, true, false)
	add("FalconDeployment", "falcondeployments", fd("falconImageAnalyzer"), true, false, false)
	add("FalconDeployment", "falcondeployments", fd("falconContainerSensor"), true, true, true)
	return out
}

func nameOf(f field, role string) string {
	return strings.ToLower(fmt.Sprintf("%s-%s-%s", f.kind[len("Falcon"):], role, strings.ReplaceAll(strings.Join(f.path[1:], "-"), "_", "-")))
}

func TestInlineFieldRules(t *testing.T) {
	ctx := context.Background()
	fs := fields()

	t.Run("a value is rejected on create, with the message", func(t *testing.T) {
		for _, f := range fs {
			err := cl.Create(ctx, f.with(f.newObj(nameOf(f, "create")), valueA))
			require.Error(t, err, f.name())
			assert.True(t, apierrors.IsInvalid(err), "%s: %v", f.name(), err)
			assert.Contains(t, err.Error(), f.msg, f.name())
		}
	})

	// Newer API servers copy the value of a failing string field into the error, so the rules sit on the object that
	// holds the field instead; the submitted value must not appear anywhere in the error.
	t.Run("the error for a rejected create does not repeat the submitted value", func(t *testing.T) {
		for _, f := range fs {
			err := cl.Create(ctx, f.with(f.newObj(nameOf(f, "echo-create")), f.echo()))
			require.Error(t, err, f.name())
			assert.Contains(t, err.Error(), f.msg, f.name())
			assert.NotContains(t, err.Error(), f.echo(), f.name())
		}
	})

	t.Run("an object without the field is accepted, and adding the field is rejected", func(t *testing.T) {
		for _, f := range fs {
			o := f.newObj(nameOf(f, "add"))
			require.NoError(t, cl.Create(ctx, o), f.name())
			f.with(o, valueA)
			err := cl.Update(ctx, o)
			require.Error(t, err, f.name())
			assert.True(t, apierrors.IsInvalid(err), "%s: %v", f.name(), err)
			assert.Contains(t, err.Error(), f.msg, f.name())
		}
	})

	t.Run("the error for a rejected update does not repeat the submitted value", func(t *testing.T) {
		for _, f := range fs {
			o := f.newObj(nameOf(f, "echo-add"))
			require.NoError(t, cl.Create(ctx, o), f.name())
			f.with(o, f.echo())
			err := cl.Update(ctx, o)
			require.Error(t, err, f.name())
			assert.Contains(t, err.Error(), f.msg, f.name())
			assert.NotContains(t, err.Error(), f.echo(), f.name())
		}
	})

	t.Run("an empty value is accepted on create", func(t *testing.T) {
		for _, f := range fs {
			if f.emptyOK() {
				assert.NoError(t, cl.Create(ctx, f.with(f.newObj(nameOf(f, "empty")), "")), f.name())
			}
		}
	})

	// Objects that hold a value from before the rules existed, seeded while the rules are removed.
	roles := []string{"change", "keep", "sibling", "remove", "clear", "delete"}
	var seeded []client.Object
	for _, f := range fs {
		for _, role := range roles {
			o := f.with(f.newObj(nameOf(f, role)), valueA)
			o.SetFinalizers([]string{hold})
			seeded = append(seeded, o)
		}
	}
	require.NoError(t, crdtest.Seed(ctx, cl, seeded...))
	get := func(f field, role string) *unstructured.Unstructured {
		o := f.newObj(nameOf(f, role))
		require.NoError(t, cl.Get(ctx, types.NamespacedName{Name: o.GetName()}, o), f.name())
		return o
	}

	t.Run("changing a stored value is rejected", func(t *testing.T) {
		for _, f := range fs {
			o := get(f, "change")
			f.with(o, valueB)
			err := cl.Update(ctx, o)
			require.Error(t, err, f.name())
			assert.Contains(t, err.Error(), f.msg, f.name())
			assert.NotContains(t, err.Error(), valueA, f.name()+": the stored value")
			assert.NotContains(t, err.Error(), valueB, f.name()+": the submitted value")
		}
	})

	t.Run("leaving a stored value unchanged is accepted, so it never blocks other updates", func(t *testing.T) {
		for _, f := range fs {
			o := get(f, "keep")
			o.SetLabels(map[string]string{"touched": "yes"})
			assert.NoError(t, cl.Update(ctx, o), f.name())
		}
	})

	t.Run("leaving a stored value unchanged while editing a sibling field is accepted", func(t *testing.T) {
		for _, f := range fs {
			o := get(f, "sibling")
			path, val := f.sibling()
			require.NoError(t, unstructured.SetNestedField(o.Object, val, path...), f.name())
			require.NoError(t, cl.Update(ctx, o), f.name())
			got := get(f, "sibling")
			stored, _ := f.value(got)
			assert.Equal(t, valueA, stored, f.name()+": the stored value is untouched")
			edited, _, _ := unstructured.NestedString(got.Object, path...)
			assert.Equal(t, val, edited, f.name()+": the sibling edit was applied")
		}
	})

	t.Run("removing a stored value is accepted", func(t *testing.T) {
		for _, f := range fs {
			o := get(f, "remove")
			unstructured.RemoveNestedField(o.Object, f.path...)
			assert.NoError(t, cl.Update(ctx, o), f.name())
			v, ok := f.value(get(f, "remove"))
			assert.False(t, ok && v != "", f.name())
		}
	})

	t.Run("clearing a stored value to empty is accepted", func(t *testing.T) {
		for _, f := range fs {
			if !f.emptyOK() {
				continue
			}
			o := get(f, "clear")
			f.with(o, "")
			assert.NoError(t, cl.Update(ctx, o), f.name())
		}
	})

	t.Run("deletion is safe: metadata, finalizer and status updates and DELETE all succeed for a resource holding a value", func(t *testing.T) {
		for _, f := range fs {
			o := get(f, "delete")

			// A status update, as the controller writes conditions.
			require.NoError(t, unstructured.SetNestedSlice(o.Object, []any{map[string]any{
				"type": "Failed", "status": "False", "reason": "UnsupportedField", "message": "fields are no longer supported",
				"lastTransitionTime": "2026-01-01T00:00:00Z",
			}}, "status", "conditions"), f.name())
			assert.NoError(t, cl.Status().Update(ctx, o), "status update: "+f.name())

			// A metadata update, such as an annotation.
			o = get(f, "delete")
			o.SetAnnotations(map[string]string{"note": "x"})
			assert.NoError(t, cl.Update(ctx, o), "metadata update: "+f.name())

			// DELETE, then removing the finalizer, which is what lets the object go.
			require.NoError(t, cl.Delete(ctx, get(f, "delete")), "delete: "+f.name())
			o = get(f, "delete")
			assert.NotNil(t, o.GetDeletionTimestamp(), f.name())
			o.SetFinalizers(nil)
			assert.NoError(t, cl.Update(ctx, o), "finalizer removal: "+f.name())
			err := cl.Get(ctx, types.NamespacedName{Name: o.GetName()}, f.newObj(o.GetName()))
			assert.True(t, apierrors.IsNotFound(err), "the object is gone: "+f.name())
		}
	})
}

type nsCase struct {
	kind  string
	build func(name string, fsNamespace string) *unstructured.Unstructured
}

func TestFalconSecretNamespaceRule(t *testing.T) {
	ctx := context.Background()
	mk := func(kind, installNamespace string) func(name, fsNamespace string) *unstructured.Unstructured {
		return func(name, fsNamespace string) *unstructured.Unstructured {
			o := &unstructured.Unstructured{}
			o.SetGroupVersionKind(schema.GroupVersionKind{Group: group, Version: version, Kind: kind})
			o.SetName(name)
			spec := map[string]any{"falconSecret": map[string]any{"enabled": true, "secretName": "falcon-creds"}}
			if installNamespace != "" {
				spec["installNamespace"] = installNamespace
			}
			if fsNamespace != "" {
				spec["falconSecret"].(map[string]any)["namespace"] = fsNamespace
			}
			o.Object["spec"] = spec
			return o
		}
	}
	cases := []nsCase{
		{"FalconNodeSensor", mk("FalconNodeSensor", "falcon-system")},
		{"FalconAdmission", mk("FalconAdmission", "falcon-kac")},
		{"FalconContainer", mk("FalconContainer", "falcon-system")},
		{"FalconImageAnalyzer", mk("FalconImageAnalyzer", "falcon-iar")},
		{"FalconClusterGuard", mk("FalconClusterGuard", "falcon-system")},
	}
	installNS := map[string]string{"FalconNodeSensor": "falcon-system", "FalconAdmission": "falcon-kac", "FalconContainer": "falcon-system",
		"FalconImageAnalyzer": "falcon-iar", "FalconClusterGuard": "falcon-system"}

	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			lower := strings.ToLower(c.kind)
			assert.NoError(t, cl.Create(ctx, c.build(lower+"-unset", "")), "namespace unset is accepted")
			assert.NoError(t, cl.Create(ctx, c.build(lower+"-equal", installNS[c.kind])), "namespace equal to installNamespace is accepted")

			err := cl.Create(ctx, c.build(lower+"-other", "somewhere-else"))
			require.Error(t, err)
			assert.True(t, apierrors.IsInvalid(err), "%v", err)
			assert.Contains(t, err.Error(), "falconSecret.namespace must equal installNamespace")

			// A resource stored before the rule existed can still be deleted.
			old := c.build(lower+"-stored", "somewhere-else")
			old.SetFinalizers([]string{hold})
			require.NoError(t, crdtest.Seed(ctx, cl, old))
			stored := c.build(lower+"-stored", "")
			require.NoError(t, cl.Get(ctx, types.NamespacedName{Name: lower + "-stored"}, stored))
			require.NoError(t, cl.Delete(ctx, stored))
			require.NoError(t, cl.Get(ctx, types.NamespacedName{Name: lower + "-stored"}, stored))
			stored.SetFinalizers(nil)
			assert.NoError(t, cl.Update(ctx, stored), "finalizer removal on a resource whose falconSecret.namespace is not installNamespace")
		})
	}
}

// TestSamplesAreAcceptedAndHoldNoCredential applies every sample to the API server, which runs the CRD rules, and checks
// that none of them sets a credential field.
func TestSamplesAreAcceptedAndHoldNoCredential(t *testing.T) {
	ctx := context.Background()
	paths, err := filepath.Glob(filepath.Join("..", "..", "config", "samples", "falcon_v1alpha1_*.yaml"))
	require.NoError(t, err)
	require.NotEmpty(t, paths)

	for _, p := range paths {
		t.Run(filepath.Base(p), func(t *testing.T) {
			raw, err := os.ReadFile(p)
			require.NoError(t, err)
			text := string(raw)
			for _, banned := range []string{"client_id:", "client_secret:", "provisioning_token:", "aidrCollectorApiToken:"} {
				assert.NotContains(t, text, banned)
			}
			assert.Contains(t, text, "kubectl create secret generic", "the sample says how to create the Secret")

			obj := &unstructured.Unstructured{}
			require.NoError(t, yamlUnmarshal(raw, obj))
			// The sample keeps its own name; the dry run stores nothing.
			obj.SetNamespace("")
			// The values are placeholders the user fills in; dry run only checks the CRD validation.
			assert.NoError(t, cl.Create(ctx, obj, client.DryRunAll), p)
		})
	}
}

func yamlUnmarshal(raw []byte, obj *unstructured.Unstructured) error {
	var m map[string]any
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return err
	}
	obj.Object = m
	return nil
}
