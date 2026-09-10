package common

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	appslisters "k8s.io/client-go/listers/apps/v1"

	"github.com/openshift/cert-manager-operator/api/operator/v1alpha1"
	certmanoperatorlisters "github.com/openshift/cert-manager-operator/pkg/operator/listers/operator/v1alpha1"
)

const testOperandNamespace = "cert-manager"

func newApproverPolicyLister(objs ...*v1alpha1.ApproverPolicy) certmanoperatorlisters.ApproverPolicyLister {
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	for _, obj := range objs {
		_ = indexer.Add(obj)
	}
	return certmanoperatorlisters.NewApproverPolicyLister(indexer)
}

func newDeploymentLister(objs ...*appsv1.Deployment) appslisters.DeploymentLister {
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	for _, obj := range objs {
		_ = indexer.Add(obj)
	}
	return appslisters.NewDeploymentLister(indexer)
}

// TestApproverPolicyActive is table-driven over (CR exists?, Deployment exists?) ->
// bool, matching approver-policy-implementation-plan.md §1.7's requirement for this
// function -- no cluster needed, fake listers only.
func TestApproverPolicyActive(t *testing.T) {
	approverPolicyCR := &v1alpha1.ApproverPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: ApproverPolicyObjectName},
	}
	operandDeployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ApproverPolicyOperandDeploymentName,
			Namespace: testOperandNamespace,
		},
	}

	tests := []struct {
		name       string
		crExists   bool
		deployment bool
		wantActive bool
	}{
		{
			name:       "neither CR nor Deployment exists",
			crExists:   false,
			deployment: false,
			wantActive: false,
		},
		{
			name:       "CR exists, Deployment does not (bootstrap signal, not yet rolled out)",
			crExists:   true,
			deployment: false,
			wantActive: true,
		},
		{
			name:       "Deployment exists, CR does not (orphan case, §3.4)",
			crExists:   false,
			deployment: true,
			wantActive: true,
		},
		{
			name:       "both CR and Deployment exist (steady state)",
			crExists:   true,
			deployment: true,
			wantActive: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var apLister certmanoperatorlisters.ApproverPolicyLister
			if tt.crExists {
				apLister = newApproverPolicyLister(approverPolicyCR)
			} else {
				apLister = newApproverPolicyLister()
			}

			var depLister appslisters.DeploymentLister
			if tt.deployment {
				depLister = newDeploymentLister(operandDeployment)
			} else {
				depLister = newDeploymentLister()
			}

			active, err := ApproverPolicyActive(apLister, depLister, testOperandNamespace)
			if err != nil {
				t.Fatalf("ApproverPolicyActive() returned unexpected error: %v", err)
			}
			if active != tt.wantActive {
				t.Errorf("ApproverPolicyActive() = %v, want %v", active, tt.wantActive)
			}
		})
	}
}

// TestApproverPolicyActive_WrongNamespace verifies the Deployment-exists branch is
// scoped to the operand namespace, not cluster-wide -- an operand Deployment with the
// right name in an unrelated namespace must not count.
func TestApproverPolicyActive_WrongNamespace(t *testing.T) {
	decoy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ApproverPolicyOperandDeploymentName,
			Namespace: "some-other-namespace",
		},
	}

	active, err := ApproverPolicyActive(newApproverPolicyLister(), newDeploymentLister(decoy), testOperandNamespace)
	if err != nil {
		t.Fatalf("ApproverPolicyActive() returned unexpected error: %v", err)
	}
	if active {
		t.Errorf("ApproverPolicyActive() = true, want false (Deployment exists in wrong namespace)")
	}
}
