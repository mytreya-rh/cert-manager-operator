package trustmanager

import (
	"context"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/openshift/cert-manager-operator/api/operator/v1alpha1"
	"github.com/openshift/cert-manager-operator/pkg/controller/common/fakes"
)

// TestReflectApproverPolicyIntegration_ReadOnly asserts this package's
// ApproverPolicyIntegrationStaged reflection never issues a create, update, or
// delete call against the triplet's types under any input -- only Get -- matching
// approver-policy-implementation-plan.md §1.7's requirement, and that the condition
// tracks a fake triplet's presence/absence directly, independent of
// spec...ApproverPolicy.Enabled.
func TestReflectApproverPolicyIntegration_ReadOnly(t *testing.T) {
	tests := []struct {
		name           string
		policyExists   bool
		specEnabled    v1alpha1.ApproverPolicyWebhookPolicy
		wantStatus     metav1.ConditionStatus
		wantReason     string
		wantSpecMirror v1alpha1.ApproverPolicyWebhookPolicy
	}{
		{
			name:           "triplet exists, spec unset (default Enabled)",
			policyExists:   true,
			specEnabled:    "",
			wantStatus:     metav1.ConditionTrue,
			wantReason:     v1alpha1.ReasonStaged,
			wantSpecMirror: "",
		},
		{
			name:           "triplet absent, spec unset",
			policyExists:   false,
			specEnabled:    "",
			wantStatus:     metav1.ConditionFalse,
			wantReason:     v1alpha1.ReasonNotStaged,
			wantSpecMirror: "",
		},
		{
			name:           "triplet still exists even though spec says Disabled -- transient lag, must reflect reality not spec",
			policyExists:   true,
			specEnabled:    v1alpha1.ApproverPolicyWebhookDisabled,
			wantStatus:     metav1.ConditionTrue,
			wantReason:     v1alpha1.ReasonStaged,
			wantSpecMirror: v1alpha1.ApproverPolicyWebhookDisabled,
		},
		{
			name:           "triplet absent while spec says Enabled -- transient lag, must reflect reality not spec",
			policyExists:   false,
			specEnabled:    v1alpha1.ApproverPolicyWebhookEnabled,
			wantStatus:     metav1.ConditionFalse,
			wantReason:     v1alpha1.ReasonNotStaged,
			wantSpecMirror: v1alpha1.ApproverPolicyWebhookEnabled,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := testReconciler(t)
			mock := &fakes.FakeCtrlClient{}

			mock.GetCalls(func(ctx context.Context, key client.ObjectKey, obj client.Object) error {
				if _, ok := obj.(*unstructured.Unstructured); !ok {
					t.Fatalf("unexpected Get on non-unstructured object %T", obj)
				}
				if !tt.policyExists {
					return apierrors.NewNotFound(v1alpha1.Resource("certificaterequestpolicies"), key.Name)
				}
				return nil
			})
			r.CtrlClient = mock

			tm := testTrustManager().Build()
			tm.Spec.TrustManagerConfig.ApproverPolicy.Enabled = tt.specEnabled

			changed := r.reflectApproverPolicyIntegration(context.Background(), tm)
			if !changed {
				t.Errorf("reflectApproverPolicyIntegration() = false, want true (condition should be freshly set)")
			}

			cond := tm.Status.GetCondition(v1alpha1.ApproverPolicyIntegrationStaged)
			if cond == nil {
				t.Fatalf("expected ApproverPolicyIntegrationStaged condition to be set")
			}
			if cond.Status != tt.wantStatus || cond.Reason != tt.wantReason {
				t.Errorf("ApproverPolicyIntegrationStaged = (%s, %s), want (%s, %s)", cond.Status, cond.Reason, tt.wantStatus, tt.wantReason)
			}
			if tm.Status.ApproverPolicyWebhookPolicy != tt.wantSpecMirror {
				t.Errorf("Status.ApproverPolicyWebhookPolicy = %q, want %q", tm.Status.ApproverPolicyWebhookPolicy, tt.wantSpecMirror)
			}

			// The read-only guarantee itself: no write-side method may ever be
			// called by this function, for any input above.
			if mock.CreateCallCount() != 0 {
				t.Errorf("Create() called %d times, want 0 -- this function must be read-only", mock.CreateCallCount())
			}
			if mock.UpdateCallCount() != 0 {
				t.Errorf("Update() called %d times, want 0 -- this function must be read-only", mock.UpdateCallCount())
			}
			if mock.DeleteCallCount() != 0 {
				t.Errorf("Delete() called %d times, want 0 -- this function must be read-only", mock.DeleteCallCount())
			}
			if mock.PatchCallCount() != 0 {
				t.Errorf("Patch() called %d times, want 0 -- this function must be read-only", mock.PatchCallCount())
			}
			// StatusUpdate is the caller's (updateStatusObservedState's) job, not
			// this function's -- it only mutates the in-memory struct.
			if mock.StatusUpdateCallCount() != 0 {
				t.Errorf("StatusUpdate() called %d times, want 0 -- this function only mutates in-memory status, the caller persists it", mock.StatusUpdateCallCount())
			}
		})
	}
}
