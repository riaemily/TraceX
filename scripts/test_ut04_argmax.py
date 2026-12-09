import numpy as np

def run_test():
    print("\n" + "=" * 65)
    print("UT-04: MAXIMUM-PROBABILITY SELECTION FUNCTION")
    print("=" * 65)

    probabilities = np.array([
        [0.05, 0.10, 0.70, 0.15],
        [0.60, 0.10, 0.20, 0.10],
        [0.10, 0.20, 0.15, 0.55],
    ])

    predicted_classes = np.argmax(probabilities, axis=1)

    expected_classes = np.array([2, 0, 3])

    assert np.array_equal(predicted_classes, expected_classes)
    print("[PASS] Highest-probability classes selected correctly.")

    assert np.all(
        probabilities[np.arange(len(probabilities)), predicted_classes]
        == probabilities.max(axis=1)
    )
    print("[PASS] Selected class has the maximum probability.")

    print("-" * 65)
    print("UT-04 RESULT: ALL CHECKS PASSED")
    print("=" * 65)


if __name__ == "__main__":
    run_test()
