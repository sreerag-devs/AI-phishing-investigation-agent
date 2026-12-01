"""
Simplified Evaluation Script
Works with minimal dependencies - gracefully handles missing matplotlib
"""
import pandas as pd
import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.agent import PhishingInvestigationAgent

# Try to import matplotlib, but continue without it
try:
    import matplotlib.pyplot as plt
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False
    print("Note: matplotlib not available - skipping visualizations")


def load_dataset(filepath='data/sample_emails.csv'):
    """Load labeled email dataset."""
    try:
        df = pd.read_csv(filepath)
        print(f"✓ Loaded {len(df)} emails from {filepath}")
        print(f"  - Phishing: {sum(df['label'] == 1)}")
        print(f"  - Legitimate: {sum(df['label'] == 0)}")
        return df
    except Exception as e:
        print(f"✗ Error loading dataset: {e}")
        return None


def evaluate_agent(df):
    """Evaluate the AI agent on labeled dataset."""
    print("\n" + "="*60)
    print("EVALUATING AI PHISHING INVESTIGATION AGENT")
    print("="*60)

    agent = PhishingInvestigationAgent()

    predictions = []
    risk_scores = []
    risk_levels = []
    true_labels = df['label'].values

    print("\nRunning investigations...")
    for idx, row in df.iterrows():
        try:
            # Run investigation
            report = agent.investigate(
                row['email_text'],
                sender=row['sender'],
                subject=row['subject']
            )

            # Convert risk level to binary prediction
            prediction = 1 if report.risk_level in ['HIGH', 'MEDIUM'] else 0

            predictions.append(prediction)
            risk_scores.append(report.risk_score)
            risk_levels.append(report.risk_level)

            print(f"  [{idx+1}/{len(df)}] Risk: {report.risk_level:6s} (Score: {report.risk_score:5.1f}) | True: {'Phishing' if row['label']==1 else 'Legit   '}")

        except Exception as e:
            print(f"  [ERROR] Failed to process email {idx+1}: {e}")
            predictions.append(0)
            risk_scores.append(0)
            risk_levels.append("LOW")

    # Calculate metrics manually (no sklearn needed)
    correct = sum(1 for i in range(len(predictions)) if predictions[i] == true_labels[i])
    accuracy = correct / len(predictions)

    # Confusion matrix
    tp = sum(1 for i in range(len(predictions)) if predictions[i] == 1 and true_labels[i] == 1)
    fp = sum(1 for i in range(len(predictions)) if predictions[i] == 1 and true_labels[i] == 0)
    tn = sum(1 for i in range(len(predictions)) if predictions[i] == 0 and true_labels[i] == 0)
    fn = sum(1 for i in range(len(predictions)) if predictions[i] == 0 and true_labels[i] == 1)

    # Calculate metrics
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0

    return {
        'accuracy': accuracy,
        'precision': precision,
        'recall': recall,
        'f1_score': f1_score,
        'fpr': fpr,
        'fnr': fnr,
        'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
        'predictions': predictions,
        'risk_scores': risk_scores,
        'risk_levels': risk_levels,
        'true_labels': true_labels
    }


def print_results(results):
    """Print evaluation results."""
    print("\n" + "="*60)
    print("EVALUATION RESULTS")
    print("="*60)

    print(f"\n📊 Overall Performance:")
    print(f"  Accuracy:  {results['accuracy']:.1%}")
    print(f"  Precision: {results['precision']:.1%}")
    print(f"  Recall:    {results['recall']:.1%}")
    print(f"  F1-Score:  {results['f1_score']:.1%}")

    print(f"\n⚠️ Error Rates:")
    print(f"  False Positive Rate: {results['fpr']:.1%}")
    print(f"  False Negative Rate: {results['fnr']:.1%}")

    print(f"\n📈 Confusion Matrix:")
    print(f"                 Predicted")
    print(f"               Legit  Phishing")
    print(f"  Actual Legit   {results['tn']:3d}     {results['fp']:3d}")
    print(f"        Phishing {results['fn']:3d}     {results['tp']:3d}")

    print(f"\n  True Positives:  {results['tp']} (Correctly identified phishing)")
    print(f"  True Negatives:  {results['tn']} (Correctly identified legitimate)")
    print(f"  False Positives: {results['fp']} (Legitimate flagged as phishing)")
    print(f"  False Negatives: {results['fn']} (Phishing missed)")

    # Risk level distribution
    from collections import Counter
    risk_counts = Counter(results['risk_levels'])
    print(f"\n📊 Risk Level Distribution:")
    for level in ['LOW', 'MEDIUM', 'HIGH']:
        count = risk_counts.get(level, 0)
        print(f"  {level:6s}: {count:2d} emails")

    print("\n" + "="*60)
    print("SUMMARY")
    print("="*60)

    print(f"\n✓ Evaluated {len(results['predictions'])} emails")
    print(f"✓ Overall accuracy: {results['accuracy']:.1%}")

    if results['accuracy'] >= 0.8:
        print("✓ Performance meets target threshold (≥80%)")
    else:
        print("⚠️ Performance below target threshold (80%)")

    if results['fpr'] < 0.15:
        print("✓ Acceptable false positive rate (<15%)")
    else:
        print("⚠️ Consider reducing false positives")

    if results['fnr'] < 0.15:
        print("✓ Acceptable false negative rate (<15%)")
    else:
        print("⚠️ Some phishing emails are being missed")

    print("\n📝 Notes:")
    print("  • This is a synthetic demonstration dataset")
    print("  • Small sample size (20 emails)")
    print("  • Not representative of real-world distribution")
    print("  • Results demonstrate system capability, not production accuracy")


def main():
    """Main evaluation function."""
    print("="*60)
    print("AI PHISHING INVESTIGATION AGENT")
    print("Simplified Evaluation Script")
    print("="*60)

    # Load dataset
    df = load_dataset()
    if df is None or len(df) == 0:
        print("\n✗ Cannot proceed without dataset")
        print("  Make sure data/sample_emails.csv exists")
        return

    # Run evaluation
    try:
        results = evaluate_agent(df)
        print_results(results)

        print("\n" + "="*60)
        print("EVALUATION COMPLETE!")
        print("="*60)

    except Exception as e:
        print(f"\n✗ Evaluation failed: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()
