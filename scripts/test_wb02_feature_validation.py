import pandas as pd
import sys; sys.path.insert(0, "."); from src.detection.detection_engine import TraceXDetectionEngine

# Load the authoritative 65-feature list
features = pd.read_csv(
    "dataset/reports/feature_preparation/final_feature_list.csv"
)["Feature"].tolist()

# Create an engine without loading ML models
engine = TraceXDetectionEngine.__new__(TraceXDetectionEngine)
engine.feature_columns = features

print("EXPECTED FEATURES:", len(features))

# TEST 1: Valid 65-feature input
valid_df = pd.DataFrame({feature: [1] for feature in features})
result = engine.validate_flows(valid_df)

test1 = len(result.columns) == 65 and list(result.columns) == features
print("\nTEST 1 - Valid 65 features:", "PASS" if test1 else "FAIL")
print("Returned columns:", len(result.columns))

# TEST 2: Missing one required feature
missing_df = valid_df.drop(columns=[features[-1]])

try:
    engine.validate_flows(missing_df)
    test2 = False
except ValueError as e:
    test2 = "Missing required features" in str(e)

print("\nTEST 2 - Missing feature:", "PASS" if test2 else "FAIL")

# TEST 3: Extra metadata column
extra_df = valid_df.copy()
extra_df["Extra_Metadata"] = "test"

extra_result = engine.validate_flows(extra_df)
test3 = (
    len(extra_result.columns) == 65
    and "Extra_Metadata" not in extra_result.columns
)

print("\nTEST 3 - Extra column:", "PASS" if test3 else "FAIL")
print("Returned columns:", len(extra_result.columns))

# TEST 4: Shuffled feature columns
shuffled_df = valid_df[features[::-1]]
shuffled_result = engine.validate_flows(shuffled_df)

test4 = list(shuffled_result.columns) == features
print("\nTEST 4 - Shuffled columns:", "PASS" if test4 else "FAIL")

# Overall result
all_tests = [test1, test2, test3, test4]
print("\nWB-02 OVERALL RESULT:", "PASS" if all(all_tests) else "FAIL")
