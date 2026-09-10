package certmanager

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/informers"

	operatorv1 "github.com/openshift/api/operator/v1"
	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/v1helpers"

	"github.com/openshift/cert-manager-operator/api/operator/v1alpha1"
	"github.com/openshift/cert-manager-operator/pkg/controller/common"
	certmanoperatorinformers "github.com/openshift/cert-manager-operator/pkg/operator/informers/externalversions"
	"github.com/openshift/cert-manager-operator/pkg/operator/operatorclient"
)

const (
	autoApproverControllerName = operatorName + "-auto-approver"
)

// AutoApproverController computes the AutoApproverDisabled and
// OrphanedApproverPolicyOperand status conditions on CertManager/cluster (see
// api/operator/v1alpha1/conditions.go for both) -- the OR-check described in
// approver-policy-implementation-plan.md §1.4.1 and
// approver-policy-seamless-design.md §3.1/§3.4/§4.2. It performs no writes to
// CertManager.spec -- only reads spec.disableAutoApproval -- and its only side
// effect is the two status conditions below. The actual RBAC removal/re-creation
// this condition drives lives in NewCertManagerControllerStaticResourcesController's
// conditional resource set (cert_manager_controller_deployment.go), which reads the
// same predicate independently rather than depending on this controller's condition
// having already been written -- avoiding a two-hop dependency between two
// independently-resyncing controllers for something that must never lag.
type AutoApproverController struct {
	operatorClient               v1helpers.OperatorClient
	certManagerOperatorInformers certmanoperatorinformers.SharedInformerFactory
	kubeInformersForTargetNs     informers.SharedInformerFactory
	eventRecorder                events.Recorder
}

// NewAutoApproverController constructs the AutoApproverController described above.
func NewAutoApproverController(
	operatorClient v1helpers.OperatorClient,
	certManagerOperatorInformers certmanoperatorinformers.SharedInformerFactory,
	kubeInformersForTargetNs informers.SharedInformerFactory,
	eventRecorder events.Recorder,
) factory.Controller {
	c := &AutoApproverController{
		operatorClient:               operatorClient,
		certManagerOperatorInformers: certManagerOperatorInformers,
		kubeInformersForTargetNs:     kubeInformersForTargetNs,
		eventRecorder:                eventRecorder.WithComponentSuffix("auto-approver"),
	}

	return factory.New().
		WithInformers(
			operatorClient.Informer(),
			certManagerOperatorInformers.Operator().V1alpha1().CertManagers().Informer(),
			certManagerOperatorInformers.Operator().V1alpha1().ApproverPolicies().Informer(),
			kubeInformersForTargetNs.Apps().V1().Deployments().Informer(),
		).
		WithInformersQueueKeyFunc(
			func(obj runtime.Object) string { return "cluster" },
			certManagerOperatorInformers.Operator().V1alpha1().ApproverPolicies().Informer(),
			kubeInformersForTargetNs.Apps().V1().Deployments().Informer(),
		).
		WithSync(c.sync).
		ToController(autoApproverControllerName, c.eventRecorder)
}

// autoApproverState is the pure, table-driven core of the OR-check: given the three
// independent inputs, it returns the (status, reason) pair for AutoApproverDisabled
// per approver-policy-seamless-design.md §4.2's table, and the (status, reason) pair
// for OrphanedApproverPolicyOperand per §3.4. Split out from sync() for direct
// unit-testability with no informers/fakes involved.
func autoApproverState(disableAutoApprovalSpec string, approverPolicyCRExists, operandDeploymentExists bool) (
	autoApproverDisabled operatorv1.ConditionStatus, autoApproverReason string,
	orphaned operatorv1.ConditionStatus, orphanedReason string,
) {
	switch {
	case disableAutoApprovalSpec == "true":
		autoApproverDisabled, autoApproverReason = operatorv1.ConditionTrue, v1alpha1.ReasonDisabledBySpec
	case operandDeploymentExists:
		// Checked before the CR-exists branch: this is the fail-safe, steady-state
		// branch that must win even once the CR is gone (§3.4's orphan case) --
		// order here doesn't change the *value* (both branches produce the same
		// Status), only which Reason is reported, and the Deployment-exists reason
		// is the more informative one to surface once the operand is actually up.
		autoApproverDisabled, autoApproverReason = operatorv1.ConditionTrue, v1alpha1.ReasonApproverPolicyDeploymentActive
	case approverPolicyCRExists:
		autoApproverDisabled, autoApproverReason = operatorv1.ConditionTrue, v1alpha1.ReasonApproverPolicyRequested
	default:
		autoApproverDisabled, autoApproverReason = operatorv1.ConditionFalse, v1alpha1.ReasonAutoApprovalEnabled
	}

	if operandDeploymentExists && !approverPolicyCRExists {
		orphaned, orphanedReason = operatorv1.ConditionTrue, v1alpha1.ReasonOrphaned
	} else {
		orphaned, orphanedReason = operatorv1.ConditionFalse, v1alpha1.ReasonNotOrphaned
	}

	return
}

func (c *AutoApproverController) sync(ctx context.Context, syncCtx factory.SyncContext) error {
	certManager, err := c.certManagerOperatorInformers.Operator().V1alpha1().CertManagers().Lister().Get("cluster")
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("failed to get certmanagers.operator.openshift.io/cluster: %w", err)
	}

	// common.ApproverPolicyActive OR's these two branches together for the single
	// AutoApproverDisabled decision, but this controller additionally needs them
	// distinguished (for OrphanedApproverPolicyOperand and the
	// DeploymentActive-vs-Requested reason split), so they're read individually here
	// rather than calling that helper -- see its doc comment for why they're both
	// still exposed as one function for the one caller (this one) that only needs
	// the OR'd boolean.
	_, approverPolicyCRErr := c.certManagerOperatorInformers.Operator().V1alpha1().ApproverPolicies().Lister().Get(common.ApproverPolicyObjectName)
	if approverPolicyCRErr != nil && !apierrors.IsNotFound(approverPolicyCRErr) {
		return fmt.Errorf("failed to get approverpolicies.operator.openshift.io/%s: %w", common.ApproverPolicyObjectName, approverPolicyCRErr)
	}
	approverPolicyCRExists := approverPolicyCRErr == nil

	_, deploymentErr := c.kubeInformersForTargetNs.Apps().V1().Deployments().Lister().Deployments(operatorclient.TargetNamespace).Get(common.ApproverPolicyOperandDeploymentName)
	if deploymentErr != nil && !apierrors.IsNotFound(deploymentErr) {
		return fmt.Errorf("failed to get deployment %s/%s: %w", operatorclient.TargetNamespace, common.ApproverPolicyOperandDeploymentName, deploymentErr)
	}
	operandDeploymentExists := deploymentErr == nil

	autoApproverDisabled, autoApproverReason, orphaned, orphanedReason := autoApproverState(
		certManager.Spec.DisableAutoApproval, approverPolicyCRExists, operandDeploymentExists,
	)

	_, _, err = v1helpers.UpdateStatus(ctx, c.operatorClient,
		v1helpers.UpdateConditionFn(operatorv1.OperatorCondition{
			Type:               v1alpha1.AutoApproverDisabled,
			Status:             autoApproverDisabled,
			Reason:             autoApproverReason,
			LastTransitionTime: metav1.Now(),
		}),
		v1helpers.UpdateConditionFn(operatorv1.OperatorCondition{
			Type:               v1alpha1.OrphanedApproverPolicyOperand,
			Status:             orphaned,
			Reason:             orphanedReason,
			LastTransitionTime: metav1.Now(),
		}),
	)
	if err != nil {
		return fmt.Errorf("failed to update CertManager status conditions: %w", err)
	}

	return nil
}
