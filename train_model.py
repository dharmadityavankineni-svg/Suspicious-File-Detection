
import json
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

DATA = "data/sample_dataset.csv"
df = pd.read_csv(DATA)
cols = ["extension","size_bytes","entropy","printable_ratio","magic_mismatch",
        "keyword_count","double_extension","executable_extension"]
X, y = df[cols], df["label"]
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.25, random_state=42, stratify=y
)
prep = ColumnTransformer([
    ("cat", OneHotEncoder(handle_unknown="ignore"), ["extension"]),
    ("num", StandardScaler(), ["size_bytes","entropy","printable_ratio",
       "magic_mismatch","keyword_count","double_extension","executable_extension"])
])
model = Pipeline([("prep", prep), ("clf", RandomForestClassifier(
    n_estimators=160, random_state=42, class_weight="balanced"
))])
model.fit(X_train, y_train)
pred = model.predict(X_test)
metrics = {
    "accuracy": round(accuracy_score(y_test,pred),3),
    "precision": round(precision_score(y_test,pred,zero_division=0),3),
    "recall": round(recall_score(y_test,pred,zero_division=0),3),
    "f1": round(f1_score(y_test,pred,zero_division=0),3),
    "confusion_matrix": confusion_matrix(y_test,pred).tolist()
}
joblib.dump(model, "models/suspicious_file_model.joblib")
with open("models/metrics.json","w") as f:
    json.dump(metrics,f,indent=2)
print("Training complete.")
print(json.dumps(metrics,indent=2))
