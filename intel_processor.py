import pandas as pd
import feedparser
import os
import json
from openai import OpenAI

print("Initialisation du pipeline de Threat Intelligence...")
print("Extraction des dernières actualités de sécurité depuis 'The Hacker News'...")

# =====================================================================
# 1. Configuration de l'API OpenAI (Sécurisée via variables d'environnement)
# =====================================================================
# Récupération de la clé API sans l'exposer dans le code source
api_key = os.getenv("OPENAI_API_KEY")
client = OpenAI(api_key=api_key)

# =====================================================================
# 2. Extraction des données (Data Ingestion via flux RSS)
# =====================================================================
rss_url = "https://feeds.feedburner.com/TheHackersNews"
feed = feedparser.parse(rss_url)

real_news = []
# Sélection des 5 dernières actualités pour optimiser le temps et les coûts d'API
for entry in feed.entries[:5]:
    real_news.append({
        "title": entry.title,
        "link": entry.link,
        "published": entry.published
    })

# =====================================================================
# 3. Logique d'analyse LLM (Classification sémantique des menaces)
# =====================================================================
def analyze_with_llm(text):
    """
    Envoie le titre de l'actualité à OpenAI pour en extraire la criticité,
    la catégorie et l'action recommandée sous format structuré (JSON).
    """
    prompt = f"""
    Tu es un analyste expert en cybersécurité (SOC). Analyse ce titre d'actualité et classe-le.
    Titre : "{text}"
    
    Réponds UNIQUEMENT avec un objet JSON valide contenant exactement ces trois clés (en anglais) :
    - "Severity" (Low, Medium, High, ou Critical)
    - "Category" (Ex: Vulnerability, Malware, Phishing, Info, etc.)
    - "Action" (Recommandation technique courte, ex: "Patch Immediately", "Monitor")
    """
    
    try:
        # Appel API vers le modèle gpt-3.5-turbo (efficace et adapté pour la structuration de texte)
        response = client.chat.completions.create(
            model="gpt-3.5-turbo",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.1, # Température très basse pour garantir des réponses factuelles et logiques
            response_format={ "type": "json_object" } # Forcer le LLM à retourner un format JSON strict
        )
        
        # Désérialisation de la réponse JSON
        result_json = json.loads(response.choices[0].message.content)
        return result_json
        
    except Exception as e:
        print(f"Erreur lors de l'appel API pour '{text}': {e}")
        # Valeurs par défaut en cas d'échec de la requête (Fail-safe)
        return {"Severity": "Unknown", "Category": "Error", "Action": "Manual Check"}

# =====================================================================
# 4. Exécution du pipeline sur les données extraites
# =====================================================================
results = []
for item in real_news:
    print(f"Analyse IA en cours pour : {item['title']}")
    analysis = analyze_with_llm(item['title'])
    results.append({**item, **analysis})

# =====================================================================
# 5. Génération et sauvegarde du rapport final (Data Output)
# =====================================================================
df = pd.DataFrame(results)
# Sauvegarde des résultats dans un fichier CSV (qui sera récupéré par le pipeline CI/CD)
with open('security_report.csv', 'w', encoding='utf-8-sig') as f:
    f.write('sep=;\n') # Cette ligne force Excel à utiliser le point-virgule
    df.to_csv(f, index=False, sep=';')

print("Exécution du pipeline terminée. Le rapport de sécurité est généré avec succès !")
