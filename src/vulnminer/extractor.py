import re
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

class StaticCodeFeatureExtractor(BaseEstimator, TransformerMixin):
    """
    Extrae 12 características estáticas y estructurales de fragmentos de código
    y configuración para complementar la vectorización léxica TF-IDF.
    """
    def fit(self, X, y=None):
        return self

    def transform(self, X):
        features = [self._extract_single(str(code)) for code in X]
        return np.array(features, dtype=float)

    def get_feature_names_out(self, input_features=None):
        return np.array([
            "has_dynamic_sql",
            "has_param_sql",
            "has_auth_guard",
            "has_owner_check",
            "has_hardcoded_secret",
            "has_env_secret",
            "has_insecure_config",
            "has_external_request",
            "has_weak_crypto",
            "has_strong_crypto",
            "line_count",
            "symbol_density",
        ])

    def _extract_single(self, code: str) -> list[float]:
        low = code.lower()

        has_dynamic_sql = int(bool(re.search(
            r'(select|insert|update|delete)\s+.*(\+|\$\{|\{.*\}|%\s*\()', low
        )))
        has_param_sql = int(bool(re.search(
            r'(\.where\(|\.filter\(|prepare\(|bindparam|\?\s*,|:\w+)', low
        )))
        has_auth_guard = int(bool(re.search(
            r'(@useguards|depends\(get_current_user|jwtauthguard|@login_required|authorization)', low
        )))
        has_owner_check = int(bool(re.search(
            r'(owner_id|userid|user\.id|forbidden|403|unauthorized)', low
        )))
        has_hardcoded_secret = int(bool(re.search(
            r'(secret|password|passwd|api_key|jwt_secret)\s*[:=]\s*["\'][^"\']{5,}["\']', low
        )))
        has_env_secret = int(bool(re.search(
            r'(os\.environ|os\.getenv|process\.env|configservice)', low
        )))
        has_insecure_config = int(bool(re.search(
            r'(allow_origins\s*=\s*\[\s*["\']\*["\']|origin\s*:\s*["\']\*["\']|debug\s*=\s*true|user\s+root|include\s*:\s*["\']\*["\']|verify\s*=\s*false)', low
        )))
        has_external_request = int(bool(re.search(
            r'(requests\.(get|post)|axios\.(get|post)|httpx\.|fetch\()', low
        )))
        has_weak_crypto = int(bool(re.search(
            r'(md5|sha1|http://(?!localhost|127\.0\.0\.1))', low
        )))
        has_strong_crypto = int(bool(re.search(
            r'(bcrypt|argon2|passlib|cryptcontext|ssl:\s*\n?\s*enabled:\s*true)', low
        )))

        lines = code.splitlines()
        line_count = float(len(lines))
        symbols = len(re.findall(r'[{}\[\]()=<>!+\-*/$@#:]', code))
        symbol_density = symbols / max(len(code), 1)

        return [
            has_dynamic_sql,
            has_param_sql,
            has_auth_guard,
            has_owner_check,
            has_hardcoded_secret,
            has_env_secret,
            has_insecure_config,
            has_external_request,
            has_weak_crypto,
            has_strong_crypto,
            line_count,
            symbol_density,
        ]
