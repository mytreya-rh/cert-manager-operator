package certmanager

import (
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"

	configinformers "github.com/openshift/client-go/config/informers/externalversions"
	"github.com/openshift/library-go/pkg/controller/factory"
	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/resource/resourceapply"
	"github.com/openshift/library-go/pkg/operator/staticresourcecontroller"
	"github.com/openshift/library-go/pkg/operator/status"
	"github.com/openshift/library-go/pkg/operator/v1helpers"

	"github.com/openshift/cert-manager-operator/pkg/controller/common"
	"github.com/openshift/cert-manager-operator/pkg/operator/assets"
	certmanoperatorinformers "github.com/openshift/cert-manager-operator/pkg/operator/informers/externalversions"
	"github.com/openshift/cert-manager-operator/pkg/operator/operatorclient"
	"github.com/openshift/cert-manager-operator/pkg/operator/utils"
)

const (
	certManagerControllerStaticResourcesControllerName = operatorName + "-controller-static-resources-"
	certManagerControllerDeploymentControllerName      = operatorName + "-controller-deployment"
	certManagerControllerDeploymentFile                = "cert-manager-deployment/controller/cert-manager-deployment.yaml"
)

var (
	certManagerControllerAssetFiles = []string{
		"cert-manager-deployment/cert-manager-namespace.yaml",
		"cert-manager-deployment/controller/cert-manager-cluster-view-cr.yaml",
		"cert-manager-deployment/controller/cert-manager-controller-certificates-cr.yaml",
		"cert-manager-deployment/controller/cert-manager-controller-certificates-crb.yaml",
		"cert-manager-deployment/controller/cert-manager-controller-challenges-cr.yaml",
		"cert-manager-deployment/controller/cert-manager-controller-challenges-crb.yaml",
		"cert-manager-deployment/controller/cert-manager-controller-clusterissuers-cr.yaml",
		"cert-manager-deployment/controller/cert-manager-controller-clusterissuers-crb.yaml",
		"cert-manager-deployment/controller/cert-manager-controller-ingress-shim-cr.yaml",
		"cert-manager-deployment/controller/cert-manager-controller-ingress-shim-crb.yaml",
		"cert-manager-deployment/controller/cert-manager-controller-issuers-cr.yaml",
		"cert-manager-deployment/controller/cert-manager-controller-issuers-crb.yaml",
		"cert-manager-deployment/controller/cert-manager-controller-orders-cr.yaml",
		"cert-manager-deployment/controller/cert-manager-controller-orders-crb.yaml",
		"cert-manager-deployment/controller/cert-manager-edit-cr.yaml",
		"cert-manager-deployment/controller/cert-manager-leaderelection-rb.yaml",
		"cert-manager-deployment/controller/cert-manager-leaderelection-role.yaml",
		"cert-manager-deployment/controller/cert-manager-sa.yaml",
		"cert-manager-deployment/controller/cert-manager-svc.yaml",
		"cert-manager-deployment/controller/cert-manager-tokenrequest-rb.yaml",
		"cert-manager-deployment/controller/cert-manager-tokenrequest-role.yaml",
		"cert-manager-deployment/controller/cert-manager-view-cr.yaml",
		"cert-manager-deployment/cert-manager/cert-manager-controller-certificatesigningrequests-cr.yaml",
		"cert-manager-deployment/cert-manager/cert-manager-controller-certificatesigningrequests-crb.yaml",
	}

	// certManagerAutoApproveAssetFiles grant cert-manager's own controller
	// ServiceAccount "approve" permission on its usual signers -- this is what makes
	// cert-manager's built-in CertificateRequest auto-approver actually able to
	// self-approve. Applied only when AutoApproverDisabled is False; removed the
	// moment it's True (approver-policy-implementation-plan.md §1.4.1,
	// approver-policy-seamless-design.md §3.1/§4.2) so there's never a moment where
	// both cert-manager's built-in approver and approver-policy could both act on the
	// same CertificateRequest.
	certManagerAutoApproveAssetFiles = []string{
		"cert-manager-deployment/cert-manager/cert-manager-controller-approve-cert-manager-io-cr.yaml",
		"cert-manager-deployment/cert-manager/cert-manager-controller-approve-cert-manager-io-crb.yaml",
	}
)

func NewCertManagerControllerStaticResourcesController(operatorClient v1helpers.OperatorClient,
	kubeClientContainer *resourceapply.ClientHolder,
	kubeInformersForNamespaces v1helpers.KubeInformersForNamespaces,
	certManagerOperatorInformers certmanoperatorinformers.SharedInformerFactory,
	eventsRecorder events.Recorder) factory.Controller {
	// shouldKeepAutoApproveRBAC is the same OR-check autoApproverState()
	// (autoapprover.go) computes for the AutoApproverDisabled *condition* --
	// evaluated independently here, against the same underlying listers, rather than
	// depending on that condition having already been written by
	// AutoApproverController. Two controllers deriving the same fact from the same
	// inputs, instead of one waiting on the other's write, so RBAC removal is never a
	// resync cycle behind the condition that's supposed to describe it.
	shouldKeepAutoApproveRBAC := func() bool {
		certManager, err := certManagerOperatorInformers.Operator().V1alpha1().CertManagers().Lister().Get("cluster")
		if err != nil {
			// No CertManager yet, or a transient lister error: default to the
			// pre-existing, always-on behavior (keep RBAC present) rather than
			// guessing -- matches this function's own error handling for the two
			// lookups below.
			return true
		}
		if certManager.Spec.DisableAutoApproval == "true" {
			return false
		}
		active, err := common.ApproverPolicyActive(
			certManagerOperatorInformers.Operator().V1alpha1().ApproverPolicies().Lister(),
			kubeInformersForNamespaces.InformersFor(operatorclient.TargetNamespace).Apps().V1().Deployments().Lister(),
			operatorclient.TargetNamespace,
		)
		if err != nil {
			return true
		}
		return !active
	}

	return staticresourcecontroller.NewStaticResourceController(
		certManagerControllerStaticResourcesControllerName,
		assets.Asset,
		certManagerControllerAssetFiles,
		kubeClientContainer,
		operatorClient,
		eventsRecorder,
	).WithConditionalResources(
		assets.Asset,
		certManagerAutoApproveAssetFiles,
		shouldKeepAutoApproveRBAC,
		nil, // nil => delete exactly when shouldKeepAutoApproveRBAC() is false
	).AddKubeInformers(kubeInformersForNamespaces).AddInformer(
		certManagerOperatorInformers.Operator().V1alpha1().CertManagers().Informer(),
	).AddInformer(
		certManagerOperatorInformers.Operator().V1alpha1().ApproverPolicies().Informer(),
	)
}

func NewCertManagerControllerDeploymentController(operatorClient v1helpers.OperatorClientWithFinalizers,
	certManagerOperatorInformers certmanoperatorinformers.SharedInformerFactory,
	infraInformers utils.OptionalInformer[configinformers.SharedInformerFactory],
	kubeClient kubernetes.Interface,
	kubeInformersForTargetNamespace informers.SharedInformerFactory,
	eventsRecorder events.Recorder, targetVersion string, versionRecorder status.VersionGetter, trustedCAConfigmapName, cloudCredentialsSecretName string) factory.Controller {
	return newGenericDeploymentController(

		certManagerControllerDeploymentControllerName,
		targetVersion,
		certManagerControllerDeploymentFile,
		operatorClient,
		certManagerOperatorInformers,
		infraInformers,
		kubeClient,
		kubeInformersForTargetNamespace,
		eventsRecorder,
		versionRecorder,
		trustedCAConfigmapName,
		cloudCredentialsSecretName,
	)
}
