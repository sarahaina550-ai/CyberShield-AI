import pandas as pd
import pickle
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from app.url_scanner import extract_features, features_to_list

df   = pd.read_csv('datasets/phishing_urls.csv')
# Adjust these column names to match your CSV file exactly
urls   = df['url'].tolist()
labels = df['label'].tolist()   # 1 = phishing, 0 = legitimate

print(f"Dataset loaded: {len(urls)} URLs")
print("Extracting features... (may take a few minutes)")

X = [features_to_list(extract_features(str(u))) for u in urls]
y = labels

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42)

model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
model.fit(X_train, y_train)

y_pred = model.predict(X_test)
print(f"\nAccuracy: {accuracy_score(y_test, y_pred)*100:.2f}%")
print(classification_report(y_test, y_pred, target_names=['Legitimate','Phishing']))

save_path = os.path.join(os.path.dirname(__file__), 'phishing_model.pkl')
with open(save_path, 'wb') as f:
    pickle.dump(model, f)
print(f"\nModel saved to {save_path}")