"""
Evaluation Script
Evaluates the AI Phishing Investigation Agent on labeled dataset.
"""
import pandas as pd
import numpy as np
from typing import Dict, List, Tuple
import matplotlib.pyplot as plt
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.agent import PhishingInvestigationAgent
from src.models import PhishingClassifier, ModelEvaluator


def load_dataset(filepath: str = 'data/sample_emails.csv') -> pd.DataFrame:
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


def evaluate_agent(df: pd.DataFrame) -> Dict:
    """
    Evaluate the AI agent on labeled dataset.

    Returns evaluation metrics.
    """
    print("\n" + "="*60)
    print("EVALUATING AI PHISHING INVESTIGATION AGENT")
    print("="*60)

    agent = PhishingInvestigationAgent()

    predictions = []
    risk_scores = []
    risk_levels = []

    print("\nRunning investigations...")
    for idx, row in df.iterrows():
        # Run investigation
        report = agent.investigate(
            row['email_text'],
            sender=row['sender'],
            subject=row['subject']
        )

        # Convert risk level to binary prediction
        # HIGH or MEDIUM = phishing (1), LOW = legitimate (0)
        prediction = 1 if report.risk_level in ['HIGH', 'MEDIUM'] else 0

        predictions.append(prediction)
        risk_scores.append(report.risk_score)
        risk_levels.append(report.risk_level)

        print(f"  [{idx+1}/{len(df)}] Risk: {report.risk_level} | True: {'Phishing' if row['label']==1 else 'Legit'}")

    # Calculate metrics
    true_labels = df['label'].values

    accuracy = accuracy_score(true_labels, predictions)
    conf_matrix = confusion_matrix(true_labels, predictions)
    class_report = classification_report(true_labels, predictions,
                                         target_names=['Legitimate', 'Phishing'],
                                         output_dict=True)

    # Calculate additional metrics
    tn, fp, fn, tp = conf_matrix.ravel()

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0

    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0

    results = {
        'accuracy': accuracy,
        'precision': precision,
        'recall': recall,
        'f1_score': f1_score,
        'false_positive_rate': fpr,
        'false_negative_rate': fnr,
        'confusion_matrix': conf_matrix,
        'classification_report': class_report,
        'predictions': predictions,
        'risk_scores': risk_scores,
        'risk_levels': risk_levels,
        'true_labels': true_labels
    }

    return results


def print_evaluation_results(results: Dict):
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
    print(f"  False Positive Rate: {results['false_positive_rate']:.1%}")
    print(f"  False Negative Rate: {results['false_negative_rate']:.1%}")

    print(f"\n📈 Confusion Matrix:")
    conf_matrix = results['confusion_matrix']
    print(f"                 Predicted")
    print(f"               Legit  Phishing")
    print(f"  Actual Legit   {conf_matrix[0][0]:3d}     {conf_matrix[0][1]:3d}")
    print(f"        Phishing {conf_matrix[1][0]:3d}     {conf_matrix[1][1]:3d}")

    tn, fp, fn, tp = conf_matrix.ravel()
    print(f"\n  True Positives:  {tp} (Correctly identified phishing)")
    print(f"  True Negatives:  {tn} (Correctly identified legitimate)")
    print(f"  False Positives: {fp} (Legitimate flagged as phishing)")
    print(f"  False Negatives: {fn} (Phishing missed)")

    print(f"\n📋 Detailed Classification Report:")
    class_report = results['classification_report']
    for label in ['Legitimate', 'Phishing']:
        if label in class_report:
            metrics = class_report[label]
            print(f"\n  {label}:")
            print(f"    Precision: {metrics['precision']:.1%}")
            print(f"    Recall:    {metrics['recall']:.1%}")
            print(f"    F1-Score:  {metrics['f1-score']:.1%}")
            print(f"    Support:   {int(metrics['support'])}")


def visualize_results(results: Dict, save_path: str = 'evaluation_results.png'):
    """Create visualization of results."""
    fig, axes = plt.subplots(2, 2, figsize=(12, 10))

    # Confusion Matrix
    ax = axes[0, 0]
    conf_matrix = results['confusion_matrix']
    im = ax.imshow(conf_matrix, cmap='Blues')
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(['Legitimate', 'Phishing'])
    ax.set_yticklabels(['Legitimate', 'Phishing'])
    ax.set_xlabel('Predicted')
    ax.set_ylabel('Actual')
    ax.set_title('Confusion Matrix')

    for i in range(2):
        for j in range(2):
            ax.text(j, i, conf_matrix[i, j], ha='center', va='center',
                   color='white' if conf_matrix[i, j] > conf_matrix.max()/2 else 'black',
                   fontsize=20, fontweight='bold')

    # Metrics Bar Chart
    ax = axes[0, 1]
    metrics = ['Accuracy', 'Precision', 'Recall', 'F1-Score']
    values = [results['accuracy'], results['precision'],
              results['recall'], results['f1_score']]
    bars = ax.bar(metrics, values, color=['#4CAF50', '#2196F3', '#FF9800', '#9C27B0'])
    ax.set_ylim([0, 1])
    ax.set_ylabel('Score')
    ax.set_title('Performance Metrics')
    ax.axhline(y=0.8, color='r', linestyle='--', alpha=0.3)

    for bar in bars:
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., height,
                f'{height:.2f}', ha='center', va='bottom')

    # Risk Score Distribution
    ax = axes[1, 0]
    phishing_scores = [results['risk_scores'][i] for i in range(len(results['risk_scores']))
                      if results['true_labels'][i] == 1]
    legit_scores = [results['risk_scores'][i] for i in range(len(results['risk_scores']))
                   if results['true_labels'][i] == 0]

    ax.hist([legit_scores, phishing_scores], bins=10, label=['Legitimate', 'Phishing'],
            color=['green', 'red'], alpha=0.6)
    ax.set_xlabel('Risk Score')
    ax.set_ylabel('Count')
    ax.set_title('Risk Score Distribution')
    ax.legend()
    ax.axvline(x=30, color='orange', linestyle='--', alpha=0.5, label='Medium threshold')
    ax.axvline(x=65, color='red', linestyle='--', alpha=0.5, label='High threshold')

    # Risk Level Distribution
    ax = axes[1, 1]
    risk_level_counts = pd.Series(results['risk_levels']).value_counts()
    colors_map = {'LOW': '#4CAF50', 'MEDIUM': '#FF9800', 'HIGH': '#F44336'}
    colors = [colors_map.get(level, 'gray') for level in risk_level_counts.index]

    ax.bar(risk_level_counts.index, risk_level_counts.values, color=colors)
    ax.set_xlabel('Risk Level')
    ax.set_ylabel('Count')
    ax.set_title('Risk Level Distribution')

    for i, (level, count) in enumerate(risk_level_counts.items()):
        ax.text(i, count, str(count), ha='center', va='bottom')

    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches='tight')
    print(f"\n✓ Visualization saved to {save_path}")

    return fig


def main():
    """Main evaluation function."""
    print("AI Phishing Investigation Agent - Evaluation")
    print("=" * 60)

    # Load dataset
    df = load_dataset()

    if df is None or len(df) == 0:
        print("✗ Cannot proceed without dataset")
        return

    # Evaluate agent
    results = evaluate_agent(df)

    # Print results
    print_evaluation_results(results)

    # Create visualizations
    try:
        visualize_results(results)
    except Exception as e:
        print(f"\n⚠️ Could not create visualizations: {e}")

    # Summary
    print("\n" + "="*60)
    print("EVALUATION SUMMARY")
    print("="*60)

    print(f"\n✓ Evaluation completed on {len(df)} emails")
    print(f"✓ Overall accuracy: {results['accuracy']:.1%}")

    if results['accuracy'] >= 0.8:
        print("✓ Performance meets target threshold (≥80%)")
    else:
        print("⚠️ Performance below target threshold (80%)")

    if results['false_positive_rate'] < 0.1:
        print("✓ Low false positive rate (<10%)")
    else:
        print("⚠️ Consider reducing false positives")

    if results['false_negative_rate'] < 0.1:
        print("✓ Low false negative rate (<10%)")
    else:
        print("⚠️ Some phishing emails are being missed")

    print("\n📝 Limitations:")
    print("  • Synthetic dataset - not representative of real-world distribution")
    print("  • Small sample size - larger dataset needed for robust evaluation")
    print("  • No temporal validation - phishing tactics evolve over time")
    print("  • Binary classification - real scenarios have more nuance")

    print("\n💡 Next Steps:")
    print("  • Collect more diverse training data")
    print("  • Test with real-world phishing examples")
    print("  • Conduct user studies to evaluate practical effectiveness")
    print("  • Continuously update detection patterns")

    print("\n" + "="*60)
    print("Evaluation complete!")
    print("="*60)


if __name__ == "__main__":
    main()
