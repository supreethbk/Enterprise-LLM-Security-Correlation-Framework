class EvaluationMetrics:
    """
    Calculate classification metrics for the
    security correlation engine.
    """

    def __init__(self):
        self.true_positive = 0
        self.true_negative = 0
        self.false_positive = 0
        self.false_negative = 0

    def update(self, actual_attack: bool, detected_attack: bool):
        """
        Update the confusion matrix using one scenario.
        """

        if actual_attack and detected_attack:
            self.true_positive += 1

        elif not actual_attack and not detected_attack:
            self.true_negative += 1

        elif not actual_attack and detected_attack:
            self.false_positive += 1

        elif actual_attack and not detected_attack:
            self.false_negative += 1

    def calculate(self):
        """
        Calculate precision, recall, F1-score,
        and false-positive rate.
        """

        tp = self.true_positive
        tn = self.true_negative
        fp = self.false_positive
        fn = self.false_negative

        precision = (
            tp / (tp + fp)
            if (tp + fp) > 0
            else 0.0
        )

        recall = (
            tp / (tp + fn)
            if (tp + fn) > 0
            else 0.0
        )

        f1_score = (
            2 * precision * recall
            / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )

        false_positive_rate = (
            fp / (fp + tn)
            if (fp + tn) > 0
            else 0.0
        )

        return {
            "true_positive": tp,
            "true_negative": tn,
            "false_positive": fp,
            "false_negative": fn,
            "precision": precision,
            "recall": recall,
            "f1_score": f1_score,
            "false_positive_rate": false_positive_rate,
        }