import sys; sys.path.append('C:/Users/shail/mynewproject');
import django; import os; os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'myproject.settings'); django.setup()
from security_callback import DetectionEngine
engine = DetectionEngine()
text = """
def calculate_entropy(text: str) -> float:
    # Calculate Shannon entropy
    if not text:
        return 0.0
    
    clean = text.replace(' ', '').replace('-', '')
    if len(clean) == 0:
        return 0.0
    
    counts = Counter(clean)
    total = len(clean)
    
    entropy = -sum(
        (count / total) * math.log2(count / total)
        for count in counts.values()
    )
    
    return entropy
"""
print('Text Length:', len(text))
findings = engine.detect(text)
print('Findings:', findings)
