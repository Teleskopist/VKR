import pandas as pd
import matplotlib.pyplot as plt
from matplotlib.patches import Circle

points = pd.read_csv("points.csv", names=["x","y","label"])
pclusters = pd.read_csv("p-clusters.csv", names=["x","y", "drifted", "radius"])
oclusters = pd.read_csv("o-clusters.csv", names=["x","y", "drifted", "radius", "persistence_score"])

fig, ax = plt.subplots(figsize=(8,6))

# точки
colors = {
    "cluster_1": "green",
    "cluster_2": "orange",
    "noise": "gray"
}

for lbl, clr in colors.items():
    subset = points[points["label"] == lbl]
    plt.scatter(
        subset["x"], subset["y"],
        c=clr, label=lbl, alpha=0.4
    )

# p-кластеры
for _, row in pclusters.iterrows():
    color = "red"
    circle = Circle(
        (row["x"], row["y"]),
        row["radius"],
        color=color,
        fill=False,
        linewidth=2
    )
    ax.add_patch(circle)

# o-кластеры
for _, row in oclusters.iterrows():
    color = "purple" if row["persistence_score"] > 100 else "blue"
    circle = Circle(
        (row["x"], row["y"]),
        row["radius"],
        color=color,
        fill=False,
        linewidth=2,
    )
    ax.add_patch(circle)
    
plt.xlabel("Feature 1")
plt.ylabel("Feature 2")
plt.title("DenStream: points and formed clusters")
plt.legend()
plt.grid(True)
plt.show()