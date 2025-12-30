# ============================================================
#   IMPORT LIBRARIES
# ============================================================
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from sklearn.preprocessing import MinMaxScaler
from sklearn.ensemble import RandomForestClassifier
from imblearn.over_sampling import SMOTE
import joblib
import time

# ============================================================
#   LOAD DATASET
# ============================================================
missing_values = ["n/a", "na", "Infinity"]

print("\n================ LOADING DATA ================")
df = pd.read_csv("urls_final_complete.csv", 
                 na_values=missing_values,
                 engine='python',
                 skipinitialspace=True)

print("Rows:", df.shape[0])
print("Columns:", df.shape[1])

# Drop rows with missing label
df = df.dropna(subset=[df.columns[-1]])

# Fill missing numeric values
df = df.fillna(0)

# ============================================================
#   FEATURES + LABEL
# ============================================================
X = df.iloc[:, :-1]          # all columns except last
y = df.iloc[:, -1]           # last column (label)

print("\n================ FEATURE LIST ================")
print(list(X.columns))

print("\nTotal number of features:", X.shape[1])

# ============================================================
#   APPLY SMOTE
# ============================================================
print("\n================ APPLYING SMOTE ================")
oversample = SMOTE()
X_resampled, y_resampled = oversample.fit_resample(X, y)

print("Before SMOTE:", len(y))
print("After SMOTE:", len(y_resampled))

# ============================================================
#   SPLIT DATA
# ============================================================
X_train, X_test, y_train, y_test = train_test_split(
    X_resampled, y_resampled, test_size=0.20, random_state=42
)

# ============================================================
#   SCALING
# ============================================================
scaler = MinMaxScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# ============================================================
#   TRAIN RANDOM FOREST
# ============================================================
classifier = RandomForestClassifier(
    n_estimators=10,
    criterion='entropy',
    random_state=0
)

print("\n================ TRAINING RANDOM FOREST ================")
start_time = time.time()
classifier.fit(X_train_scaled, y_train)
print("Training time:", time.time() - start_time)

# ============================================================
#   TEST
# ============================================================
start_time = time.time()
y_pred = classifier.predict(X_test_scaled)
print("Testing time:", time.time() - start_time)

# ============================================================
#   EVALUATE
# ============================================================
print("\n================ EVALUATION ================")
print("Accuracy:", accuracy_score(y_test, y_pred))
print("\nClassification Report:\n")
print(classification_report(y_test, y_pred))

# ============================================================
#   MODEL INFORMATION
# ============================================================
print("\n================ MODEL INFO ================")
print("X_train shape:", X_train_scaled.shape)
print("Model expects features:", classifier.n_features_in_)

# ============================================================
#   SAVE MODEL + SCALER (READY FOR SERVER)
# ============================================================
joblib.dump(classifier, "new_model.pkl")
joblib.dump(scaler, "new_scaler.pkl")

print("\nModel and scaler saved as model.pkl and scaler.pkl")
print("========================================================")
