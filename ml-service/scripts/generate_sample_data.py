"""Generate a deterministic, URL-only labeled dataset for development and smoke tests."""
import argparse, random
from pathlib import Path
import pandas as pd

GOOD=["https://www.wikipedia.org/wiki/Security", "https://docs.python.org/3/library/", "https://www.example.com/about", "https://github.com/openai", "https://www.mozilla.org/en-US/", "https://www.nhs.uk/conditions/"]
BAD=["http://secure-login-verify-account.example.xyz/signin?session=19384", "http://paypal.com.user-confirm.example.net/update", "https://192.168.2.4/login?verify=account", "http://xn--paypa-4ve.example.com/confirm", "http://account-banking-security.example.ru/wp-admin?token=12345"]
def generate(path: Path, rows: int=1200, seed: int=42):
    rng=random.Random(seed); data=[]
    for i in range(rows):
        label=i%2
        base=rng.choice(GOOD if label else BAD)
        if label: url=base + (f"?page={rng.randrange(1,900)}" if rng.random()<.35 else "")
        else: url=base + (f"&id={rng.randrange(10000,99999)}" if "?" in base and rng.random()<.5 else "")
        data.append({"URL":url,"label":label})
    path.parent.mkdir(parents=True, exist_ok=True); pd.DataFrame(data).to_csv(path,index=False)
    return path
if __name__=="__main__":
    p=argparse.ArgumentParser(); p.add_argument("--output",default="data/sample_urls.csv"); p.add_argument("--rows",type=int,default=1200); a=p.parse_args(); print(generate(Path(a.output),a.rows))
