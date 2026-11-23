"""Text model: optional TF-IDF classifier, otherwise offline demo Naive Bayes."""
from __future__ import annotations
from collections import Counter
from functools import lru_cache
import csv
import json
import math
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
LABELS = ('legitimate', 'spam', 'phishing')
TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9'_-]{1,25}", re.I)

class DemoNaiveBayes:
    """True multinomial Naive Bayes; dataset is synthetic and NOT a research benchmark."""
    def __init__(self, data_path: Path = ROOT / 'training_data.csv'):
        self.counts = {label: Counter() for label in LABELS}
        self.docs, self.totals, vocabulary = Counter(), Counter(), set()
        with data_path.open(encoding='utf-8', newline='') as infile:
            for row in csv.DictReader(infile):
                label, message = row['label'], row['text']
                if label not in LABELS:
                    raise ValueError(f'Unknown training label: {label}')
                tokens = TOKEN_RE.findall(message.lower())
                self.counts[label].update(tokens)
                self.docs[label] += 1
                self.totals[label] += len(tokens)
                vocabulary.update(tokens)
        self.vocab = vocabulary
        self.n = sum(self.docs.values())
        if not self.n or not self.vocab:
            raise ValueError('The training data file is empty')

    def predict(self, text: str) -> dict[str, float]:
        words = Counter(t for t in TOKEN_RE.findall(text.lower()) if t in self.vocab)
        scores = {}
        for label in LABELS:
            score = math.log((self.docs[label] + 1) / (self.n + len(LABELS)))
            denominator = self.totals[label] + len(self.vocab)
            for word, freq in words.items():
                score += freq * math.log((self.counts[label][word] + 1) / denominator)
            scores[label] = score
        maximum = max(scores.values())
        exps = {label: math.exp(score - maximum) for label, score in scores.items()}
        total = sum(exps.values())
        return {label: exps[label] / total for label in LABELS}

class TrainedModel:
    def __init__(self, path: Path):
        try:
            import joblib
        except ImportError as exc:
            raise RuntimeError('Install optional model dependencies: pip install -r requirements-ml.txt') from exc
        # Models are created locally by train_model.py. Never load files from untrusted sources.
        self.pipeline = joblib.load(path)
        self.name = 'TF-IDF + logistic regression (user trained)'
        meta = path.with_suffix('.json')
        self.metadata = json.loads(meta.read_text(encoding='utf-8')) if meta.exists() else {}

    def predict(self, text: str) -> dict[str, float]:
        vector = self.pipeline.predict_proba([text])[0]
        return {label: float(value) for label, value in zip(self.pipeline.classes_, vector)}

@lru_cache(maxsize=1)
def get_model():
    path = ROOT / 'models' / 'content_model.joblib'
    if path.exists():
        return TrainedModel(path)
    demo = DemoNaiveBayes()
    demo.name = 'Multinomial Naive Bayes (synthetic demo data)'
    demo.metadata = {'source': '108 synthetic teaching examples', 'validated_on_real_emails': False}
    return demo


def model_info() -> dict:
    model = get_model()
    return {'name': model.name, 'metadata': model.metadata, 'training': 'user-provided CSV' if isinstance(model, TrainedModel) else 'synthetic demo set'}
