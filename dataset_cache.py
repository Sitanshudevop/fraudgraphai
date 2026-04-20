import os
import pickle
import pandas as pd

from urllib.parse import urlparse

def get_domain(url_str):
    try:
        if not isinstance(url_str, str): return ""
        if not url_str.startswith("http"):
            url_str = "http://" + url_str
        return urlparse(url_str).netloc
    except Exception:
        return ""

CACHE_FILE = 'datasets_cache.pkl'

def load_datasets():
    # If cache exists, just load it
    if os.path.exists(CACHE_FILE):
        print("Loading datasets from cache...")
        with open(CACHE_FILE, 'rb') as f:
            return pickle.load(f)
    
    print("Building datasets cache from CSV files... This might take a minute.")
    
    # 1. Parse webphis/dataset_phishing.csv
    # status: "phishing" or "legitimate"
    phishing_urls = set()
    legit_urls = set()
    
    try:
        df_webphis = pd.read_csv('webphis/dataset_phishing.csv', usecols=['url', 'status'])
        phish_raw = df_webphis[df_webphis['status'] == 'phishing']['url'].tolist()
        legit_raw = df_webphis[df_webphis['status'] == 'legitimate']['url'].tolist()
        phishing_urls.update(get_domain(u) for u in phish_raw)
        legit_urls.update(get_domain(u) for u in legit_raw)
        print(f"Loaded {len(phishing_urls)} phishing & {len(legit_urls)} legit URLs from webphis")
    except Exception as e:
        print(f"Error loading webphis: {e}")

    # 2. Parse legit/new_data_urls.csv
    # status: 0 = phishing, 1 = legitimate
    try:
        df_legit_urls = pd.read_csv('legit/new_data_urls.csv', usecols=['url', 'status'])
        phish_raw2 = df_legit_urls[df_legit_urls['status'] == 0]['url'].tolist()
        legit_raw2 = df_legit_urls[df_legit_urls['status'] == 1]['url'].tolist()
        phishing_urls.update(get_domain(u) for u in phish_raw2)
        legit_urls.update(get_domain(u) for u in legit_raw2)
        print(f"Loaded additional URLs from legit dataset")
    except Exception as e:
        print(f"Error loading legit dataset: {e}")

    # 3. Parse paymentfraud/PS_20174392719_1491204439457_log.csv
    # isFraud == 1 -> extract nameDest (and nameOrig)
    fraud_accounts = set()
    try:
        # Load only the columns we need to save memory/time
        df_fraud = pd.read_csv('paymentfraud/PS_20174392719_1491204439457_log.csv', usecols=['nameOrig', 'nameDest', 'isFraud'])
        df_malicious = df_fraud[df_fraud['isFraud'] == 1]
        fraud_accounts.update(df_malicious['nameOrig'].tolist())
        fraud_accounts.update(df_malicious['nameDest'].tolist())
        print(f"Loaded {len(fraud_accounts)} malicious account IDs from paymentfraud")
    except Exception as e:
        print(f"Error loading paymentfraud dataset: {e}")

    # Remove shared domains (like google.com) from the phishing list 
    # to prevent major legitimate hosts from being permanently flagged globally.
    shared_domains = phishing_urls.intersection(legit_urls)
    phishing_urls.difference_update(shared_domains)
    print(f"Removed {len(shared_domains)} shared/legitimate domains from the phishing list.")

    try:
        fraud_file = "archive/Data/user_reported_fraud.txt"
        if os.path.exists(fraud_file):
            with open(fraud_file, "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.strip().split(",")
                    if len(parts) == 2:
                        ftype, entity = parts[0], parts[1]
                        if ftype == "URL":
                            phishing_urls.add(entity)
                        elif ftype == "ACCOUNT":
                            fraud_accounts.add(entity)
            print("Loaded user reported fraud data.")
    except Exception as e:
        print("Error loading user reported fraud:", e)

    # Prepare data structure
    cache_data = {
        'phishing_urls': phishing_urls,
        'legit_urls': legit_urls,
        'fraud_accounts': fraud_accounts
    }

    # Save to pickle
    with open(CACHE_FILE, 'wb') as f:
        pickle.dump(cache_data, f)
    
    print("Dataset cache built successfully.")
    return cache_data

if __name__ == "__main__":
    load_datasets()
