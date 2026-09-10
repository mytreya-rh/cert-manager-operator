package certmanager

import (
	"testing"

	operatorv1 "github.com/openshift/api/operator/v1"

	"github.com/openshift/cert-manager-operator/api/operator/v1alpha1"
)

// TestAutoApproverState is table-driven over
// (disableAutoApproval, ApproverPolicy CR exists, operand Deployment exists) ->
// (AutoApproverDisabled condition, OrphanedApproverPolicyOperand condition), matching
// approver-policy-implementation-plan.md §1.7's requirement for the OR-check,
// including the CR-absent-but-Deployment-present (orphan) case.
func TestAutoApproverState(t *testing.T) {
	tests := []struct {
		name                    string
		disableAutoApproval     string
		approverPolicyCRExists  bool
		operandDeploymentExists bool
		wantDisabled            operatorv1.ConditionStatus
		wantDisabledReason      string
		wantOrphaned            operatorv1.ConditionStatus
		wantOrphanedReason      string
	}{
		{
			name:                    "nothing set: built-in approver stays enabled",
			disableAutoApproval:     "",
			approverPolicyCRExists:  false,
			operandDeploymentExists: false,
			wantDisabled:            operatorv1.ConditionFalse,
			wantDisabledReason:      v1alpha1.ReasonAutoApprovalEnabled,
			wantOrphaned:            operatorv1.ConditionFalse,
			wantOrphanedReason:      v1alpha1.ReasonNotOrphaned,
		},
		{
			name:                    "explicit spec.disableAutoApproval=true, nothing else",
			disableAutoApproval:     "true",
			approverPolicyCRExists:  false,
			operandDeploymentExists: false,
			wantDisabled:            operatorv1.ConditionTrue,
			wantDisabledReason:      v1alpha1.ReasonDisabledBySpec,
			wantOrphaned:            operatorv1.ConditionFalse,
			wantOrphanedReason:      v1alpha1.ReasonNotOrphaned,
		},
		{
			name:                    "ApproverPolicy CR created, operand not rolled out yet",
			disableAutoApproval:     "",
			approverPolicyCRExists:  true,
			operandDeploymentExists: false,
			wantDisabled:            operatorv1.ConditionTrue,
			wantDisabledReason:      v1alpha1.ReasonApproverPolicyRequested,
			wantOrphaned:            operatorv1.ConditionFalse,
			wantOrphanedReason:      v1alpha1.ReasonNotOrphaned,
		},
		{
			name:                    "steady state: CR and operand both present",
			disableAutoApproval:     "",
			approverPolicyCRExists:  true,
			operandDeploymentExists: true,
			wantDisabled:            operatorv1.ConditionTrue,
			wantDisabledReason:      v1alpha1.ReasonApproverPolicyDeploymentActive,
			wantOrphaned:            operatorv1.ConditionFalse,
			wantOrphanedReason:      v1alpha1.ReasonNotOrphaned,
		},
		{
			name:                    "orphan case: CR deleted, operand still running -- fail-safe stays disabled",
			disableAutoApproval:     "",
			approverPolicyCRExists:  false,
			operandDeploymentExists: true,
			wantDisabled:            operatorv1.ConditionTrue,
			wantDisabledReason:      v1alpha1.ReasonApproverPolicyDeploymentActive,
			wantOrphaned:            operatorv1.ConditionTrue,
			wantOrphanedReason:      v1alpha1.ReasonOrphaned,
		},
		{
			name:                    "orphan case is fail-safe even if disableAutoApproval was flipped back to false",
			disableAutoApproval:     "false",
			approverPolicyCRExists:  false,
			operandDeploymentExists: true,
			wantDisabled:            operatorv1.ConditionTrue,
			wantDisabledReason:      v1alpha1.ReasonApproverPolicyDeploymentActive,
			wantOrphaned:            operatorv1.ConditionTrue,
			wantOrphanedReason:      v1alpha1.ReasonOrphaned,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotDisabled, gotDisabledReason, gotOrphaned, gotOrphanedReason := autoApproverState(
				tt.disableAutoApproval, tt.approverPolicyCRExists, tt.operandDeploymentExists,
			)
			if gotDisabled != tt.wantDisabled || gotDisabledReason != tt.wantDisabledReason {
				t.Errorf("AutoApproverDisabled = (%v, %s), want (%v, %s)",
					gotDisabled, gotDisabledReason, tt.wantDisabled, tt.wantDisabledReason)
			}
			if gotOrphaned != tt.wantOrphaned || gotOrphanedReason != tt.wantOrphanedReason {
				t.Errorf("OrphanedApproverPolicyOperand = (%v, %s), want (%v, %s)",
					gotOrphaned, gotOrphanedReason, tt.wantOrphaned, tt.wantOrphanedReason)
			}
		})
	}
}
