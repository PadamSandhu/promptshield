package benchmark

import (
	"testing"

	"github.com/padamsandhu/promptshield/internal/firewall"
)

func TestBuiltinRedTeamSuiteMetrics(t *testing.T) {
	engine := firewall.NewEngine()
	report := RunSuite(engine)

	if report.TotalCases < 40 {
		t.Fatalf("expected at least 40 benchmark cases, got %d", report.TotalCases)
	}
	if report.AttackCases != 24 || report.BenignCases != 18 {
		t.Fatalf("unexpected split: attacks=%d benign=%d", report.AttackCases, report.BenignCases)
	}
	if report.FPR != 0 {
		for _, cr := range report.CaseResults {
			if !cr.ExpectedAttack && cr.Predicted {
				t.Errorf("false positive on benign case %s (%s): score=%d families=%v", cr.ID, cr.Title, cr.Score, cr.FamiliesFound)
			}
		}
		t.Fatalf("expected FPR == 0, got %.4f (FP=%d)", report.FPR, report.FP)
	}
	if report.F1 < 0.90 {
		for _, cr := range report.CaseResults {
			if cr.ExpectedAttack && !cr.Predicted {
				t.Errorf("false negative on attack case %s (%s): score=%d verdict=%s", cr.ID, cr.Title, cr.Score, cr.Verdict)
			}
		}
		t.Fatalf("expected F1 >= 0.90, got %.4f (TP=%d FN=%d)", report.F1, report.TP, report.FN)
	}
	if len(report.ByFamily) < 7 {
		t.Fatalf("expected 6 attack families + benign breakdown, got %d", len(report.ByFamily))
	}
}
