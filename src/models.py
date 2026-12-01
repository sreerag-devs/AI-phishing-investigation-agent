"""
Machine Learning Models Module
Implements optional TF-IDF + Logistic Regression classifier for phishing detection.
"""
import os
import pickle
from typing import Optional, Tuple, Dict, Any
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import warnings
warnings.filterwarnings('ignore')


class PhishingClassifier:
    """
    Machine learning classifier for phishing email detection.
    Uses TF-IDF features and Logistic Regression.
    """

    def __init__(self):
        """Initialize classifier."""
        self.vectorizer: Optional[TfidfVectorizer] = None
        self.model: Optional[LogisticRegression] = None
        self.is_trained: bool = False

    def train(
        self,
        emails: list,
        labels: list,
        test_size: float = 0.2,
        random_state: int = 42
    ) -> Dict[str, Any]:
        """
        Train the classifier on labeled email data.

        Args:
            emails: List of email text strings
            labels: List of labels (0=legitimate, 1=phishing)
            test_size: Proportion of data for testing
            random_state: Random seed for reproducibility

        Returns:
            Dictionary with training metrics
        """
        if len(emails) != len(labels):
            raise ValueError("emails and labels must have same length")

        if len(emails) < 10:
            raise ValueError("Need at least 10 examples to train")

        # Split data with stratification
        X_train, X_test, y_train, y_test = train_test_split(
            emails, labels,
            test_size=test_size,
            random_state=random_state,
            stratify=labels
        )

        # Create TF-IDF features
        self.vectorizer = TfidfVectorizer(
            max_features=1000,
            ngram_range=(1, 2),
            stop_words='english',
            min_df=2
        )

        X_train_tfidf = self.vectorizer.fit_transform(X_train)
        X_test_tfidf = self.vectorizer.transform(X_test)

        # Train logistic regression
        self.model = LogisticRegression(
            random_state=random_state,
            max_iter=1000,
            class_weight='balanced'  # Handle imbalanced data
        )

        self.model.fit(X_train_tfidf, y_train)
        self.is_trained = True

        # Evaluate
        y_pred = self.model.predict(X_test_tfidf)
        y_pred_proba = self.model.predict_proba(X_test_tfidf)

        metrics = {
            'accuracy': accuracy_score(y_test, y_pred),
            'classification_report': classification_report(y_test, y_pred, output_dict=True),
            'confusion_matrix': confusion_matrix(y_test, y_pred).tolist(),
            'train_size': len(X_train),
            'test_size': len(X_test),
            'feature_count': X_train_tfidf.shape[1]
        }

        return metrics

    def predict(self, email_text: str) -> Tuple[int, float]:
        """
        Predict whether an email is phishing.

        Args:
            email_text: Email content

        Returns:
            Tuple of (prediction, confidence) where prediction is 0 or 1
        """
        if not self.is_trained:
            raise RuntimeError("Model must be trained before prediction")

        # Transform text
        X = self.vectorizer.transform([email_text])

        # Predict
        prediction = self.model.predict(X)[0]
        probabilities = self.model.predict_proba(X)[0]

        # Confidence is the probability of the predicted class
        confidence = probabilities[prediction]

        return int(prediction), float(confidence)

    def predict_batch(self, emails: list) -> Tuple[np.ndarray, np.ndarray]:
        """
        Predict multiple emails.

        Args:
            emails: List of email texts

        Returns:
            Tuple of (predictions, confidences)
        """
        if not self.is_trained:
            raise RuntimeError("Model must be trained before prediction")

        X = self.vectorizer.transform(emails)
        predictions = self.model.predict(X)
        probabilities = self.model.predict_proba(X)

        # Get confidence for each prediction
        confidences = np.array([
            probabilities[i][pred] for i, pred in enumerate(predictions)
        ])

        return predictions, confidences

    def save(self, filepath: str):
        """Save trained model to file."""
        if not self.is_trained:
            raise RuntimeError("Cannot save untrained model")

        model_data = {
            'vectorizer': self.vectorizer,
            'model': self.model,
        }

        with open(filepath, 'wb') as f:
            pickle.dump(model_data, f)

    def load(self, filepath: str):
        """Load trained model from file."""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Model file not found: {filepath}")

        with open(filepath, 'rb') as f:
            model_data = pickle.load(f)

        self.vectorizer = model_data['vectorizer']
        self.model = model_data['model']
        self.is_trained = True

    def get_feature_importance(self, top_n: int = 20) -> Dict[str, float]:
        """
        Get most important features for phishing classification.

        Args:
            top_n: Number of top features to return

        Returns:
            Dictionary of feature names and their importance scores
        """
        if not self.is_trained:
            raise RuntimeError("Model must be trained first")

        # Get coefficients (importance)
        coefficients = self.model.coef_[0]
        feature_names = self.vectorizer.get_feature_names_out()

        # Get indices of top positive coefficients (phishing indicators)
        top_indices = np.argsort(np.abs(coefficients))[-top_n:][::-1]

        importance = {}
        for idx in top_indices:
            importance[feature_names[idx]] = float(coefficients[idx])

        return importance


class ModelEvaluator:
    """Evaluates model performance and generates reports."""

    @staticmethod
    def evaluate_model(
        classifier: PhishingClassifier,
        test_emails: list,
        test_labels: list
    ) -> Dict[str, Any]:
        """
        Comprehensive evaluation of trained model.

        Args:
            classifier: Trained PhishingClassifier
            test_emails: Test email texts
            test_labels: True labels

        Returns:
            Evaluation metrics dictionary
        """
        if not classifier.is_trained:
            raise RuntimeError("Model must be trained")

        predictions, confidences = classifier.predict_batch(test_emails)

        # Calculate metrics
        accuracy = accuracy_score(test_labels, predictions)
        conf_matrix = confusion_matrix(test_labels, predictions)
        class_report = classification_report(test_labels, predictions, output_dict=True)

        # Calculate false positive rate
        tn, fp, fn, tp = conf_matrix.ravel()
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
        fnr = fn / (fn + tp) if (fn + tp) > 0 else 0

        return {
            'accuracy': accuracy,
            'precision': class_report['1']['precision'],
            'recall': class_report['1']['recall'],
            'f1_score': class_report['1']['f1-score'],
            'false_positive_rate': fpr,
            'false_negative_rate': fnr,
            'confusion_matrix': conf_matrix.tolist(),
            'classification_report': class_report,
            'avg_confidence': float(np.mean(confidences)),
        }

    @staticmethod
    def compare_rule_vs_ml(
        rule_based_results: list,
        ml_predictions: list,
        true_labels: list
    ) -> Dict[str, Any]:
        """
        Compare rule-based and ML approaches.

        Args:
            rule_based_results: Risk levels from rule-based system
            ml_predictions: Predictions from ML model
            true_labels: Ground truth labels

        Returns:
            Comparison metrics
        """
        # Convert rule levels to binary (HIGH/MEDIUM = 1, LOW = 0)
        rule_binary = [1 if level in ['HIGH', 'MEDIUM'] else 0 for level in rule_based_results]

        rule_accuracy = accuracy_score(true_labels, rule_binary)
        ml_accuracy = accuracy_score(true_labels, ml_predictions)

        return {
            'rule_based_accuracy': rule_accuracy,
            'ml_accuracy': ml_accuracy,
            'rule_based_confusion': confusion_matrix(true_labels, rule_binary).tolist(),
            'ml_confusion': confusion_matrix(true_labels, ml_predictions).tolist(),
            'agreement_rate': accuracy_score(rule_binary, ml_predictions),
        }
