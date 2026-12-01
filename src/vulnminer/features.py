"""Fase MODIFY: representación numérica del código fuente y configuración.

Se combinan dos vistas complementarias:

1. **Léxica** (``TfidfVectorizer`` con un tokenizador específico para código):
   los identificadores se dividen en sub-tokens (``findOneById`` -> ``find one by
   id``) y se conservan símbolos relevantes (``+``, ``${``, ``==``, ``*``) para que
   el modelo capture construcciones como concatenación o interpolación.
2. **Estructural / semántica** (``StaticCodeFeatureExtractor``): indicadores
   independientes del lenguaje sobre la presencia de construcciones relevantes
   para la seguridad (consultas dinámicas, guardas de autenticación, uso de
   criptografía, manejo de excepciones, límites de recursos, etc.).

Ninguna de estas características asigna por sí misma una categoría OWASP: son
entradas del modelo supervisado, que aprende sus pesos a partir de los datos.
"""
from __future__ import annotations

import math
import re

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import MaxAbsScaler

# ---------------------------------------------------------------------------
# Limpieza y tokenización
# ---------------------------------------------------------------------------
_SYMBOLS = r"\$\{|\+=|==|===|!=|!==|=>|->|::|\*\*|\|\||&&|[+*%|<>=!]"
_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+|" + _SYMBOLS)
_CAMEL_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


_COMMENT_LINE = re.compile(r"^\s*(#(?!!)|//|/\*|\*/|\*(?!\*?\s*[=(])|<!--)")
_TRAILING_COMMENT = re.compile(r"(\s{2,}#\s|\s//\s).*$")
_DOCSTRING_START = re.compile(r'^\s*[rRbBuU]?("""|\'\'\')')


def _strip_trailing_comment(line: str) -> str:
    m = _TRAILING_COMMENT.search(line)
    if not m:
        return line
    before = line[: m.start()]
    # solo si el marcador no está dentro de una cadena (número par de comillas antes)
    if before.count('"') % 2 == 0 and before.count("'") % 2 == 0 and before.count("`") % 2 == 0:
        return before
    return line


def clean_code(text: str) -> str:
    """Normaliza el fragmento (misma función en entrenamiento y en inferencia):
    tabulaciones -> espacios, elimina líneas vacías, comentarios y docstrings. Los comentarios
    no describen el comportamiento del código y en proyectos reales introducen lenguaje natural
    que el modelo confundiría con literales."""
    out, in_doc, doc_quote = [], False, ""
    for line in str(text).replace("\t", "    ").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if in_doc:
            if doc_quote in stripped:
                in_doc = False
            continue
        m = _DOCSTRING_START.match(line)
        if m:
            quote = m.group(1)
            rest = stripped.lstrip("rRbBuU")[3:]
            if quote not in rest:
                in_doc, doc_quote = True, quote
            continue
        if _COMMENT_LINE.match(line):
            continue
        line = _strip_trailing_comment(line.rstrip())
        if line.strip():
            out.append(line.rstrip())
    return "\n".join(out)


def code_tokenizer(text: str) -> list[str]:
    """Tokeniza código: identificador completo + sub-tokens camelCase/snake_case + símbolos."""
    tokens: list[str] = []
    for tok in _TOKEN_RE.findall(text):
        if tok[0].isalpha() or tok[0] == "_":
            low = tok.lower()
            parts = [p.lower() for chunk in tok.split("_") if chunk for p in _CAMEL_RE.findall(chunk)]
            if len(parts) > 1:
                tokens.extend(parts)
            tokens.append(low)
        elif tok.isdigit():
            tokens.append("<num>" if len(tok) > 2 else tok)
        else:
            tokens.append(tok)
    return tokens


# ---------------------------------------------------------------------------
# Características estructurales
# ---------------------------------------------------------------------------
_I = re.IGNORECASE
FEATURE_PATTERNS: dict[str, re.Pattern] = {
    # Acceso a datos
    "sql_keyword": re.compile(r"\b(select\s+.+\s+from|insert\s+into|update\s+\w+\s+set|delete\s+from)\b", _I),
    "sql_dynamic": re.compile(
        r"""(["'`](\s*)(select|insert|update|delete)\b[^"'`]*["'`]\s*(\+|%|\.format)|f["'](select|insert|update|delete)\b|`[^`]*(select|insert|update|delete)[^`]*\$\{|(query|execute|raw|createQuery|createNativeQuery|queryForList|sequelize\.query)\s*\([^)]*\+)""", _I),
    "sql_parameterized": re.compile(r"(\?\s*[,)]|\$\d\b|:\w+\b.*(setParameter|params?=|\{)|%s[\"']\s*,\s*[\(\[]|bindparam|setParameter|prepareStatement|text\(.+:\w+)", _I),
    "orm_safe_api": re.compile(r"(\.filter\(|\.filter_by\(|findOne\(|findById|findBy\w+|\.where\(\s*\{|getRepository|\.objects\.get\()", _I),
    # Comandos, archivos, deserialización
    "shell_exec": re.compile(r"(os\.system|subprocess\.|\bexec(Sync)?\s*\(|child_process|spawn\(|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|os\.popen)", _I),
    "shell_true": re.compile(r"shell\s*=\s*True|/bin/sh|cmd\.exe|\bsh\s+-c\b"),
    "file_access": re.compile(r"(\bopen\(|readFile|sendFile|createReadStream|Files\.(read|newInputStream)|new File\(|FileInputStream|send_file|FileResponse|Paths\.get)", _I),
    "path_sanitization": re.compile(r"(realpath|\.resolve\(|normalize\(|basename\(|secure_filename|startswith\(|startsWith\(|is_relative_to|getCanonicalPath|toRealPath)", _I),
    "unsafe_deserialization": re.compile(r"(pickle\.loads?|yaml\.load\((?![^)]*SafeLoader)|\beval\(|new Function\(|unserialize\(|ObjectInputStream|readObject\(|XMLDecoder|vm\.run|marshal\.loads|jsonpickle\.decode)", _I),
    "safe_parsing": re.compile(r"(safe_load|SafeLoader|json\.loads|JSON\.parse|ObjectMapper|model_validate|parse_obj|plainToInstance)", _I),
    # Autenticación / autorización
    "route_definition": re.compile(r"(@(app|router|bp)\.(get|post|put|patch|delete|route)|@(Get|Post|Put|Patch|Delete)\(|@(Get|Post|Put|Patch|Delete|Request)Mapping|router\.(get|post|put|patch|delete)\(|app\.(get|post|put|patch|delete)\()", _I),
    "path_param": re.compile(r"(\{\w+\}|/:\w+|@PathVariable|@Param\(|req\.params|path_params|<int:\w+>|<\w+>)"),
    "auth_dependency": re.compile(r"(@UseGuards|AuthGuard|JwtAuthGuard|Depends\(\s*(get_current_user|current_user|auth|verify|require)|@login_required|@PreAuthorize|@Secured|@RolesAllowed|@AuthenticationPrincipal|Principal\b|req\.user|request\.user|current_user|getCurrentUser|SecurityContextHolder)", _I),
    "role_check": re.compile(r"(@Roles\(|RolesGuard|hasRole|hasAuthority|hasAnyRole|require_role|is_admin|is_staff|role\s*(==|===|!=|!==|in)|\.role\b|permission_required|@permission_classes|IsAdminUser)", _I),
    "ownership_check": re.compile(r"(owner_?id|ownerId|\.user_?id\s*(==|!=|===|!==)|userId\s*(===|!==|==|!=)|created_?by|ForbiddenException|HTTP_403|status_code\s*=\s*403|AccessDeniedException|HttpStatus\.FORBIDDEN|403\b|belongs_to|\.equals\(\s*(principal|currentUser|user))", _I),
    "privileged_action": re.compile(r"(admin|/internal|promote|grant|revoke|set_?role|setRole|delete_?all|deleteAll|purge|impersonat|refund|ban\b)", _I),
    "body_binding": re.compile(r"(req\.body|@Body\(\)|@RequestBody|request\.(json|get_json|data)|\*\*\w+\.dict\(\)|\*\*\w+\.model_dump\(\)|\*\*(payload|data|body)|Object\.assign\(|copyProperties|\.update\(\s*\w+\s*,\s*(req\.body|body|dto|data)|setattr\(|__dict__\.update|\.save\(\s*(body|req\.body|payload))", _I),
    "field_whitelist": re.compile(r"(whitelist|forbidNonWhitelisted|allowed_fields|ALLOWED_FIELDS|exclude_unset|exclude=|include=|pick\(|@JsonIgnore|@JsonProperty\(access|Dto\b|DTO\b|Schema\)|BaseModel)", _I),
    "hardcoded_secret": re.compile(r"""(secret|passw(or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key|token|credentials?)\w*["']?\s*[:=]\s*["'](?!\$\{|\{\{|<|changeme\b|your|xxx|\s*["'])[^"'\s]{6,}["']""", _I),
    "config_secret_literal": re.compile(r"""^\s*[\w.\-]*(secret|password|passwd|pwd|api[_-]?key|token)[\w.\-]*\s*[:=]\s*(?!\s*$|\s*\$\{|\s*["']?\$\{|\s*["']\s*["']|\s*<)["']?[^\s"'#${}]{6,}""", _I | re.M),
    "env_secret_lookup": re.compile(r"(os\.environ|os\.getenv|getenv\(|process\.env|ConfigService|configService\.get|@Value\(\"\$\{|\$\{[A-Z_]+(:[^}]*)?\}|settings\.\w*(SECRET|KEY|PASSWORD)|secretsmanager|vault)", _I),
    "jwt_usage": re.compile(r"(\bjwt\b|jsonwebtoken|Jwts|\bjose\b|JwtService|JwtModule|access_token|bearer)", _I),
    "auth_weak_verification": re.compile(r"""(verify\s*[=:]\s*(False|false)|verify_signature["']?\s*:\s*False|ignoreExpiration\s*:\s*true|algorithms?\s*[=:]\s*\[?[^\]\n]*["']none["']|jwt\.decode\([^)]*\)(?![^\n]*(secret|key|verify))|parseUnsecured|NoOpPasswordEncoder|options=\{["']verify)""", _I),
    "plaintext_password_compare": re.compile(r"(password\w*\s*(==|===|!=|!==)\s*\w|\.equals\(\s*\w*[pP]assword|[pP]assword\w*\.equals\()"),
    "password_hashing": re.compile(r"(bcrypt|argon2|scrypt|pbkdf2|passlib|CryptContext|PasswordEncoder|check_password|verify_password|compareSync|\.compare\()", _I),
    # Configuración
    "cors_wildcard": re.compile(r"""(allow_origins\s*=\s*\[\s*["']\*|origin\s*:\s*(["']\*["']|true)|@CrossOrigin\((\s*["']\*|\s*origins\s*=\s*["']\*)|allowed-?origins\s*[:=]\s*["']?\*|Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*|allowedOrigins\(\s*["']\*|addAllowedOrigin\(\s*["']\*|cors\(\s*\))""", _I),
    "debug_enabled": re.compile(r"""(\bdebug\s*[:=]\s*(true|True|1|["']true)|DEBUG\s*=\s*(True|1|true)|FLASK_ENV\s*=\s*development|ALLOWED_HOSTS\s*=\s*\[\s*["']\*|include\s*[:=]\s*["']?\*|show-details\s*[:=]\s*always|h2\.console\.enabled\s*[:=]\s*true|web-allow-others|enableDebug)""", _I),
    "container_privileged": re.compile(r"(privileged\s*:\s*true|network_mode\s*:\s*[\"']?host|^\s*USER\s+root|cap_add|/var/run/docker\.sock|pid\s*:\s*[\"']?host)", _I | re.M),
    "container_hardening": re.compile(r"(read_only\s*:\s*true|no-new-privileges|cap_drop|^\s*USER\s+(?!root)\w+|security_opt|runAsNonRoot|readOnlyRootFilesystem)", _I | re.M),
    "exposed_db_port": re.compile(r"""["']?(0\.0\.0\.0:)?(5432|3306|27017|6379|9200|1433):(5432|3306|27017|6379|9200|1433)["']?"""),
    "security_headers": re.compile(r"(helmet|csrf|Content-Security-Policy|X-Frame-Options|HSTS|TrustedHost|secure_headers|SecurityFilterChain)", _I),
    # Peticiones salientes / TLS
    "outbound_http": re.compile(r"(requests\.(get|post|put|request)|httpx\.|aiohttp|urlopen|axios|fetch\(|got\(|node-fetch|RestTemplate|WebClient|HttpClient|HttpService|\.getForObject|\.exchange\(|urllib)", _I),
    "url_from_input": re.compile(r"""((url|uri|endpoint|webhook|callback|target|link|image|avatar)\w*\s*(=|:)\s*(req\.|request\.|body|query|params|dto\.|payload|data\[|data\.get|\w+\.get\()|@RequestParam\s*(\([^)]*\))?\s*String\s+\w*(url|uri)|(get|post)\(\s*(url|target|webhook|callback)\w*\s*[,)])""", _I),
    "url_validation": re.compile(r"(allowlist|whitelist|ALLOWED_(HOSTS|DOMAINS)|allowed_hosts|allowedHosts|urlparse|new URL\(|URI\.create|getHost\(\)|hostname\s+(not\s+)?in|is_private|isPrivate|ipaddress\.)", _I),
    "tls_verification_disabled": re.compile(r"""(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*["']?0|TrustAll|X509TrustManager|HostnameVerifier|PYTHONHTTPSVERIFY\s*[=:]\s*["']?0|ssl\.enabled\s*[:=]\s*false|CERT_NONE|check_hostname\s*=\s*False|insecureSkipVerify|InsecureTrustManager)""", _I),
    "plain_http_external": re.compile(r"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}", _I),
    # Criptografía
    "weak_crypto": re.compile(r"""(\bmd5\b|\bsha1\b|sha-1|["']MD5["']|["']SHA-?1["']|\bDES\b|DESede|/ECB/|-ecb\b|\bRC4\b|Math\.random\(|random\.(random|randint|choice)\(|new Random\(|java\.util\.Random|createCipher\()""", _I),
    "strong_crypto": re.compile(r"(sha256|sha-256|sha512|SHA3|AES/GCM|aes-256-gcm|GCM|secrets\.|token_urlsafe|token_hex|randomBytes|randomUUID|SecureRandom|uuid4|bcrypt|argon2|scrypt|pbkdf2)", _I),
    # Logging y excepciones
    "logging_call": re.compile(r"(logger\.|logging\.|log\.(info|debug|warn|error)|console\.(log|info|debug|error)|this\.logger|print\(|System\.out\.println|winston|structlog)", _I),
    "sensitive_in_log": re.compile(r"""(log\w*|console|print|System\.out)[\w.]*\([^\n]*(password|passwd|token|secret|authorization|credit|card_?number|cardNumber|cvv|ssn|api_?key|req\.headers|request\.headers|\bbody\b|req\.body)""", _I),
    "verbose_logging_config": re.compile(r"(level[\w.\-]*\s*[:=]\s*(TRACE|DEBUG)|show[-_]sql\s*[:=]\s*true|format_sql|log[-_]?(request|body|headers)|logRequestBody)", _I),
    "try_catch": re.compile(r"(\btry\s*[:{]|\bexcept\b|\bcatch\s*\(|\.catch\()"),
    "empty_or_failopen_handler": re.compile(r"(except[^\n]*:\s*\n\s*(pass|return\s+True|continue)\b|catch\s*\([^)]*\)\s*\{\s*(return\s+true;?\s*)?\}|except[^\n]*:\s*return\s+True|\.catch\(\s*\(\)\s*=>\s*(true|\{\s*\}|null)\s*\))", _I),
    "error_details_exposed": re.compile(r"""(traceback\.(format_exc|print_exc)|format_exc|printStackTrace|getStackTrace|err\.stack|error\.stack|e\.stack|str\((e|exc|err|ex)\)|repr\((e|exc)\)|e\.getMessage\(\)|err\.message|error\.message|include-stacktrace\s*[:=]\s*always|include-(message|exception|binding-errors)\s*[:=]\s*(always|true)|PROPAGATE_EXCEPTIONS)""", _I),
    "safe_error_handling": re.compile(r"(raise\s+\w+|throw\s+new|HTTPException|InternalServerErrorException|ResponseStatusException|logger\.(exception|error)|log\.error|@ExceptionHandler|ControllerAdvice)", _I),
    # Recursos
    "pagination_param": re.compile(r"(\blimit\b|\btake\b|page_?size|pageSize|per_?page|\bsize\b|PageRequest|Pageable|max-page-size|\bskip\b|offset)", _I),
    "limit_enforced": re.compile(r"(min\(|Math\.min|max\(|@Max\(|le\s*=\s*\d|lte|clamp|MAX_\w+|max[-_]?(file|request|page)[-_]?size\s*[:=]\s*\d|fileSize\s*:|limits\s*:|limit\s*:\s*['\"]\d+[km]b|MAX_CONTENT_LENGTH|@Size\(|conint|Query\([^)]*le=)", _I),
    "unbounded_resource": re.compile(r"""(max[-_]?(file|request|swallow|page)[-_]?size\s*[:=]\s*-1|limit\s*:\s*['"]\d{3,}mb|\.read\(\)|readAllBytes|getBytes\(\)|\.all\(\)|findAll\(\)|timeout\s*[:=]\s*0\b|max-page-size\s*[:=]\s*\d{5,})""", _I),
    "rate_limiting": re.compile(r"(Throttle|ThrottlerGuard|RateLimit|rate_limit|ratelimit|limiter|slowapi|Bucket4j|RequestRateLimiter|express-rate-limit|max_attempts|lockout)", _I),
    # Cadena de suministro
    "dependency_manifest": re.compile(r"(\"dependencies\"\s*:|<dependency>|^\s*[A-Za-z0-9_.\-]+\s*(==|>=|<=|~=|$)|implementation\s+['\"])", _I | re.M),
    "dependency_unpinned": re.compile(r"""(:\s*["'](\*|latest|x|>=[^"']*)["']|^\s*[A-Za-z][A-Za-z0-9_.\-]*\s*$|^\s*[A-Za-z][A-Za-z0-9_.\-]*\s*>=|FROM\s+[\w./\-]+(:latest)?\s*(AS\s+\w+)?\s*$|<version>\s*(LATEST|RELEASE|\[)|\bLATEST\b)""", _I | re.M),
    "dependency_pinned": re.compile(r"""(==\s*\d+\.\d+|:\s*["']\d+\.\d+\.\d+["']|<version>\d+\.\d+|FROM\s+[\w./\-]+:\d[\w.\-]*|@sha256:)""", _I),
    "untrusted_install": re.compile(r"(curl[^\n|]*\|\s*(ba)?sh|wget[^\n|]*\|\s*(ba)?sh|--trusted-host|--extra-index-url\s+http:|--allow-unauthenticated|npm\s+install\s+--unsafe-perm|ADD\s+https?://)", _I),
}

FEATURE_NAMES = list(FEATURE_PATTERNS) + ["log_line_count", "symbol_density", "string_literal_ratio", "config_line_ratio"]

_STRING_RE = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'|`[^`]*`")
_CONFIG_LINE_RE = re.compile(r"^\s*[\w.\-\[\]\"]+\s*[:=]")


def extract_features(code: str) -> list[float]:
    values = [1.0 if pat.search(code) else 0.0 for pat in FEATURE_PATTERNS.values()]
    lines = code.splitlines() or [""]
    n_chars = max(len(code), 1)
    symbols = len(re.findall(r"[{}\[\]()=<>!+\-*/$@#:;]", code))
    strings = sum(len(s) for s in _STRING_RE.findall(code))
    config_lines = sum(1 for line in lines if _CONFIG_LINE_RE.match(line))
    values += [
        math.log1p(len(lines)) / math.log1p(60),
        symbols / n_chars,
        strings / n_chars,
        config_lines / len(lines),
    ]
    return values


class StaticCodeFeatureExtractor(BaseEstimator, TransformerMixin):
    """Transforma fragmentos en un vector de características estructurales de seguridad."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return np.array([extract_features(str(code)) for code in X], dtype=float)

    def get_feature_names_out(self, input_features=None):
        return np.array([f"static__{n}" for n in FEATURE_NAMES])


def build_preprocessor(max_features: int = 6000, min_df: int = 2, static_weight: float = 2.0) -> FeatureUnion:
    """Pipeline de preprocesamiento reproducible: TF-IDF de tokens de código + características estáticas."""
    return FeatureUnion([
        ("tfidf", TfidfVectorizer(
            tokenizer=code_tokenizer,
            token_pattern=None,
            lowercase=False,
            ngram_range=(1, 2),
            min_df=min_df,
            max_df=0.9,
            max_features=max_features,
            sublinear_tf=True,
        )),
        ("static", Pipeline([
            ("extractor", StaticCodeFeatureExtractor()),
            ("scaler", MaxAbsScaler()),
        ])),
    ], transformer_weights={"tfidf": 1.0, "static": static_weight})


def feature_names(preprocessor: FeatureUnion) -> list[str]:
    tfidf = preprocessor.transformer_list[0][1]
    names = [f"tok__{t}" for t in tfidf.get_feature_names_out()]
    names += [f"static__{n}" for n in FEATURE_NAMES]
    return names
