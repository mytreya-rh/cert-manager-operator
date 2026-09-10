package operator

import (
	"context"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/clock"

	"github.com/openshift/library-go/pkg/operator/events"

	"github.com/openshift/cert-manager-operator/api/operator/v1alpha1"
	certmanoperatorfake "github.com/openshift/cert-manager-operator/pkg/operator/clientset/versioned/fake"
)

func newTestBootstrap(t *testing.T, objects ...runtime.Object) (*StaticResourceBootstrap, *dynamicfake.FakeDynamicClient) {
	t.Helper()

	kubeClient := k8sfake.NewSimpleClientset()

	dynamicScheme := runtime.NewScheme()
	listKinds := map[schema.GroupVersionResource]string{
		certificateRequestPolicyGVR: "CertificateRequestPolicyList",
	}
	dynamicClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(dynamicScheme, listKinds)

	certManagerOperatorClient := certmanoperatorfake.NewSimpleClientset(objects...)

	recorder := events.NewInMemoryRecorder("test", clock.RealClock{})

	return NewStaticResourceBootstrap(kubeClient, dynamicClient, certManagerOperatorClient, recorder), dynamicClient
}

func getPolicy(t *testing.T, dynamicClient *dynamicfake.FakeDynamicClient) (*unstructured.Unstructured, error) {
	t.Helper()
	return dynamicClient.Resource(certificateRequestPolicyGVR).Get(context.Background(), "trust-manager-policy", metav1.GetOptions{})
}

// TestSync_NoTrustManagerCR_DefaultsToPresent verifies that the triplet is
// created even when no TrustManager CR exists at all -- the core claim of
// approver-policy-seamless-design.md §3.3: the bootstrap's behavior is
// independent of TrustManager's existence.
func TestSync_NoTrustManagerCR_DefaultsToPresent(t *testing.T) {
	b, dynamicClient := newTestBootstrap(t)

	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() returned error: %v", err)
	}

	if _, err := getPolicy(t, dynamicClient); err != nil {
		t.Fatalf("expected certificaterequestpolicy to exist, got error: %v", err)
	}

	if _, err := b.kubeClient.RbacV1().ClusterRoles().Get(context.Background(), "trust-manager-policy-role", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected clusterrole to exist, got error: %v", err)
	}
	if _, err := b.kubeClient.RbacV1().ClusterRoleBindings().Get(context.Background(), "trust-manager-policy-binding", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected clusterrolebinding to exist, got error: %v", err)
	}
}

// TestSync_TrustManagerCRWithUnsetEnabled_DefaultsToPresent verifies an empty
// (unset) enabled field behaves like "Enabled", matching the CRD's own
// kubebuilder default.
func TestSync_TrustManagerCRWithUnsetEnabled_DefaultsToPresent(t *testing.T) {
	tm := &v1alpha1.TrustManager{
		ObjectMeta: metav1.ObjectMeta{Name: trustManagerObjectName},
	}
	b, dynamicClient := newTestBootstrap(t, tm)

	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() returned error: %v", err)
	}

	if _, err := getPolicy(t, dynamicClient); err != nil {
		t.Fatalf("expected certificaterequestpolicy to exist, got error: %v", err)
	}
}

// TestSync_TrustManagerCRWithApproverPolicyEnabled_Present is the same as
// above but with an explicit "Enabled" value.
func TestSync_TrustManagerCRWithApproverPolicyEnabled_Present(t *testing.T) {
	tm := &v1alpha1.TrustManager{
		ObjectMeta: metav1.ObjectMeta{Name: trustManagerObjectName},
		Spec: v1alpha1.TrustManagerSpec{
			TrustManagerConfig: v1alpha1.TrustManagerConfig{
				ApproverPolicy: v1alpha1.ApproverPolicyWebhookConfig{
					Enabled: v1alpha1.ApproverPolicyWebhookEnabled,
				},
			},
		},
	}
	b, dynamicClient := newTestBootstrap(t, tm)

	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() returned error: %v", err)
	}

	if _, err := getPolicy(t, dynamicClient); err != nil {
		t.Fatalf("expected certificaterequestpolicy to exist, got error: %v", err)
	}
}

// TestSync_ApproverPolicyDisabled_TripletAbsent verifies the explicit opt-out:
// the triplet is removed (or, if never created, stays absent) only when the
// admin explicitly sets enabled=="Disabled".
func TestSync_ApproverPolicyDisabled_TripletAbsent(t *testing.T) {
	tm := &v1alpha1.TrustManager{
		ObjectMeta: metav1.ObjectMeta{Name: trustManagerObjectName},
		Spec: v1alpha1.TrustManagerSpec{
			TrustManagerConfig: v1alpha1.TrustManagerConfig{
				ApproverPolicy: v1alpha1.ApproverPolicyWebhookConfig{
					Enabled: v1alpha1.ApproverPolicyWebhookDisabled,
				},
			},
		},
	}
	b, dynamicClient := newTestBootstrap(t, tm)

	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() returned error: %v", err)
	}

	if _, err := getPolicy(t, dynamicClient); !apierrors.IsNotFound(err) {
		t.Fatalf("expected certificaterequestpolicy to be absent, got err=%v", err)
	}
	if _, err := b.kubeClient.RbacV1().ClusterRoles().Get(context.Background(), "trust-manager-policy-role", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected clusterrole to be absent, got err=%v", err)
	}
}

// TestSync_FlipFromEnabledToDisabled_RemovesPreviouslyCreatedTriplet exercises
// the transition: create while enabled, then flip to disabled and verify the
// same component that created it is able to tear it back down.
func TestSync_FlipFromEnabledToDisabled_RemovesPreviouslyCreatedTriplet(t *testing.T) {
	tm := &v1alpha1.TrustManager{
		ObjectMeta: metav1.ObjectMeta{Name: trustManagerObjectName},
	}
	b, dynamicClient := newTestBootstrap(t, tm)
	ctx := context.Background()

	if err := b.Sync(ctx); err != nil {
		t.Fatalf("first Sync() returned error: %v", err)
	}
	if _, err := getPolicy(t, dynamicClient); err != nil {
		t.Fatalf("expected certificaterequestpolicy to exist after first sync, got error: %v", err)
	}

	current, err := b.certManagerOperatorClient.OperatorV1alpha1().TrustManagers().Get(ctx, trustManagerObjectName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get TrustManager: %v", err)
	}
	current.Spec.TrustManagerConfig.ApproverPolicy.Enabled = v1alpha1.ApproverPolicyWebhookDisabled
	if _, err := b.certManagerOperatorClient.OperatorV1alpha1().TrustManagers().Update(ctx, current, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("failed to update TrustManager: %v", err)
	}

	if err := b.Sync(ctx); err != nil {
		t.Fatalf("second Sync() returned error: %v", err)
	}
	if _, err := getPolicy(t, dynamicClient); !apierrors.IsNotFound(err) {
		t.Fatalf("expected certificaterequestpolicy to be removed after disabling, got err=%v", err)
	}
}

// TestSync_Idempotent_ResyncDoesNotDuplicateOrError verifies repeated Sync
// calls (modeling the periodic resync) are safe and don't error on
// already-existing resources.
func TestSync_Idempotent_ResyncDoesNotDuplicateOrError(t *testing.T) {
	b, _ := newTestBootstrap(t)
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if err := b.Sync(ctx); err != nil {
			t.Fatalf("Sync() call %d returned error: %v", i, err)
		}
	}
}

// TestSync_SelfHeals_RecreatesManuallyDeletedClusterRole models an
// out-of-band deletion (e.g. an admin fat-fingering `oc delete clusterrole`)
// being corrected by the next resync tick, per design doc §6.
func TestSync_SelfHeals_RecreatesManuallyDeletedClusterRole(t *testing.T) {
	b, _ := newTestBootstrap(t)
	ctx := context.Background()

	if err := b.Sync(ctx); err != nil {
		t.Fatalf("first Sync() returned error: %v", err)
	}

	if err := b.kubeClient.RbacV1().ClusterRoles().Delete(ctx, "trust-manager-policy-role", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("failed to delete clusterrole to simulate drift: %v", err)
	}

	if err := b.Sync(ctx); err != nil {
		t.Fatalf("second Sync() returned error: %v", err)
	}

	if _, err := b.kubeClient.RbacV1().ClusterRoles().Get(ctx, "trust-manager-policy-role", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected clusterrole to be recreated after drift, got error: %v", err)
	}
}

// TestApplyTriplet_NamespaceSelectorHardening verifies the namespace selector
// hardening (design doc §3.3.2) is actually applied to the object written to
// the cluster, not just present in the static bindata's placeholder value.
func TestApplyTriplet_NamespaceSelectorHardening(t *testing.T) {
	b, dynamicClient := newTestBootstrap(t)

	if err := b.Sync(context.Background()); err != nil {
		t.Fatalf("Sync() returned error: %v", err)
	}

	policy, err := getPolicy(t, dynamicClient)
	if err != nil {
		t.Fatalf("failed to get certificaterequestpolicy: %v", err)
	}

	matchNames, found, err := unstructured.NestedStringSlice(policy.Object, "spec", "selector", "namespace", "matchNames")
	if err != nil || !found {
		t.Fatalf("expected spec.selector.namespace.matchNames to be set, found=%v err=%v", found, err)
	}
	if len(matchNames) != 1 || matchNames[0] != "cert-manager" {
		t.Fatalf("expected matchNames=[cert-manager], got %v", matchNames)
	}
}

// TestSync_UpdatesDriftedPolicySpec verifies that if the CertificateRequestPolicy's
// spec is manually edited to differ from the desired bindata, the next Sync
// restores it (get-then-create-or-update semantics, no SSA needed since this
// is the only writer).
func TestSync_UpdatesDriftedPolicySpec(t *testing.T) {
	b, dynamicClient := newTestBootstrap(t)
	ctx := context.Background()

	if err := b.Sync(ctx); err != nil {
		t.Fatalf("first Sync() returned error: %v", err)
	}

	policy, err := getPolicy(t, dynamicClient)
	if err != nil {
		t.Fatalf("failed to get certificaterequestpolicy: %v", err)
	}
	if err := unstructured.SetNestedField(policy.Object, "tampered-value", "spec", "allowed", "commonName", "value"); err != nil {
		t.Fatalf("failed to tamper with policy: %v", err)
	}
	if _, err := dynamicClient.Resource(certificateRequestPolicyGVR).Update(ctx, policy, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("failed to update policy to simulate drift: %v", err)
	}

	if err := b.Sync(ctx); err != nil {
		t.Fatalf("second Sync() returned error: %v", err)
	}

	restored, err := getPolicy(t, dynamicClient)
	if err != nil {
		t.Fatalf("failed to get certificaterequestpolicy after resync: %v", err)
	}
	value, _, _ := unstructured.NestedString(restored.Object, "spec", "allowed", "commonName", "value")
	if value != "trust-manager.cert-manager.svc" {
		t.Fatalf("expected drifted spec to be restored to trust-manager.cert-manager.svc, got %q", value)
	}
}

// TestRemoveTriplet_TolerantOfAlreadyAbsentResources verifies removeTriplet
// (and therefore repeated Disabled syncs) doesn't error when some or all of
// the triplet's resources are already gone.
func TestRemoveTriplet_TolerantOfAlreadyAbsentResources(t *testing.T) {
	b, _ := newTestBootstrap(t)

	if err := b.removeTriplet(context.Background()); err != nil {
		t.Fatalf("removeTriplet() on a cluster with nothing created returned error: %v", err)
	}
}