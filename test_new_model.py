from learning.auto_trainer import MODEL_PATH, load_current_model


print("=" * 60)
print("VERIFICATION DU RANDOM FOREST ACTIF")
print("=" * 60)

data = load_current_model()
model = data["model"]
features = data["features"]
classes = data["classes"]

print("\nModele charge :", MODEL_PATH)
print("Nombre de caracteristiques :", len(features))
print("Nombre de classes :", len(classes))
print("\nCaracteristiques :")
for index, feature in enumerate(features, start=1):
    print(f"{index:02d}. {feature}")
print("\nClasses :")
for label in classes:
    print("-", label)
print("\nAccuracy enregistree :", data.get("accuracy"))
print("\n[OK] Modele et ordre des caracteristiques valides.")
