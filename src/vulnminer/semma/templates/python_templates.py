"""Plantillas Python (FastAPI, Flask, Django) para el dataset de casos controlados.

Cada plantilla es un fragmento realista (una función/endpoint o una sección de
configuración) con marcadores ``<<...>>`` que el generador sustituye.
"""
from __future__ import annotations


def _t(tid: str, cwe: str, framework: str, code: str, pair: str | None = None,
       artifact_type: str = "source", **extra) -> dict:
    tpl = {
        "id": tid,
        "cwe": cwe,
        "language": "python",
        "framework": framework,
        "artifact_type": artifact_type,
        "code": code,
    }
    if pair:
        tpl["pair"] = pair
    tpl.update(extra)
    return tpl


TEMPLATES: list[dict] = []

# ---------------------------------------------------------------------------
# CWE-89 Inyección SQL
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-sqli-01", "CWE-89", "fastapi", r'''
@router.get("/<<entity>>/search")
def search_<<entity>>(<<input_var>>: str, db=Depends(get_conn)):
    cur = db.cursor()
    <<noise>>
    cur.execute(f"SELECT id, <<field>> FROM <<entity>> WHERE <<field>> LIKE '%{<<input_var>>}%'")
    rows = cur.fetchall()
    return [{"id": r[0], "<<field>>": r[1]} for r in rows]
'''),
    _t("py-sqli-01-safe", "NONE", "fastapi", r'''
@router.get("/<<entity>>/search")
def search_<<entity>>(<<input_var>>: str, db=Depends(get_conn)):
    cur = db.cursor()
    <<noise>>
    cur.execute("SELECT id, <<field>> FROM <<entity>> WHERE <<field>> LIKE ?", (f"%{<<input_var>>}%",))
    rows = cur.fetchall()
    return [{"id": r[0], "<<field>>": r[1]} for r in rows]
''', pair="CWE-89"),
    _t("py-sqli-02", "CWE-89", "flask", r'''
@bp.route("/<<entity>>/by-<<field>>")
def <<entity_s>>_by_<<field>>():
    value = request.args.get("<<field>>", "")
    conn = psycopg2.connect(current_app.config["DATABASE_URL"])
    with conn, conn.cursor() as cur:
        <<noise>>
        cur.execute("SELECT * FROM <<entity>> WHERE <<field>> = '%s' ORDER BY id" % value)
        result = cur.fetchall()
    return jsonify(result)
'''),
    _t("py-sqli-02-safe", "NONE", "flask", r'''
@bp.route("/<<entity>>/by-<<field>>")
def <<entity_s>>_by_<<field>>():
    value = request.args.get("<<field>>", "")
    conn = psycopg2.connect(current_app.config["DATABASE_URL"])
    with conn, conn.cursor() as cur:
        <<noise>>
        cur.execute("SELECT * FROM <<entity>> WHERE <<field>> = %s ORDER BY id", (value,))
        result = cur.fetchall()
    return jsonify(result)
''', pair="CWE-89"),
    _t("py-sqli-03", "CWE-89", "fastapi", r'''
async def list_<<entity>>(session: AsyncSession, sort: str, <<field>>: str | None = None):
    sql = "SELECT * FROM <<entity>>"
    if <<field>>:
        sql += " WHERE <<field>> = '" + <<field>> + "'"
    sql += " ORDER BY " + sort
    <<noise>>
    result = await session.execute(text(sql))
    return result.mappings().all()
'''),
    _t("py-sqli-03-safe", "NONE", "fastapi", r'''
SORTABLE = {"created_at": <<Entity>>.created_at, "<<field>>": <<Entity>>.<<field>>}

async def list_<<entity>>(session: AsyncSession, sort: str, <<field>>: str | None = None):
    stmt = select(<<Entity>>)
    if <<field>>:
        stmt = stmt.where(<<Entity>>.<<field>> == <<field>>)
    stmt = stmt.order_by(SORTABLE.get(sort, <<Entity>>.created_at))
    <<noise>>
    result = await session.execute(stmt)
    return result.scalars().all()
''', pair="CWE-89"),
    _t("py-sqli-04", "CWE-89", "django", r'''
def <<entity>>_report(request):
    status = request.GET.get("status", "active")
    <<noise>>
    qs = <<Entity>>.objects.raw(
        "SELECT * FROM app_<<entity_s>> WHERE status = '{}' AND tenant_id = {}".format(status, request.user.tenant_id)
    )
    data = [{"id": o.pk, "<<field>>": o.<<field>>} for o in qs]
    return JsonResponse({"results": data})
'''),
    _t("py-sqli-04-safe", "NONE", "django", r'''
def <<entity>>_report(request):
    status = request.GET.get("status", "active")
    <<noise>>
    qs = <<Entity>>.objects.raw(
        "SELECT * FROM app_<<entity_s>> WHERE status = %s AND tenant_id = %s", [status, request.user.tenant_id]
    )
    data = [{"id": o.pk, "<<field>>": o.<<field>>} for o in qs]
    return JsonResponse({"results": data})
''', pair="CWE-89"),
]

# ---------------------------------------------------------------------------
# CWE-78 Inyección de comandos
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-cmdi-01", "CWE-78", "fastapi", r'''
@app.post("/diagnostics/ping")
async def ping_host(body: PingRequest):
    <<noise>>
    proc = subprocess.run(f"ping -c {body.count} {body.target}", shell=True, capture_output=True, text=True, timeout=30)
    return {"exit_code": proc.returncode, "output": proc.stdout}
'''),
    _t("py-cmdi-01-safe", "NONE", "fastapi", r'''
HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")

@app.post("/diagnostics/ping")
async def ping_host(body: PingRequest):
    if not HOSTNAME_RE.match(body.target):
        raise HTTPException(status_code=422, detail="invalid target")
    <<noise>>
    proc = subprocess.run(["ping", "-c", str(min(body.count, 5)), body.target], capture_output=True, text=True, timeout=30)
    return {"exit_code": proc.returncode, "output": proc.stdout}
''', pair="CWE-78"),
    _t("py-cmdi-02", "CWE-78", "flask", r'''
@app.route("/<<entity>>/<int:<<id_var>>>/thumbnail", methods=["POST"])
def make_thumbnail(<<id_var>>):
    name = request.form["filename"]
    size = request.form.get("size", "200x200")
    <<noise>>
    os.system("convert /data/uploads/" + name + " -resize " + size + " /data/thumbs/" + name)
    return jsonify({"status": "ok", "file": name})
'''),
    _t("py-cmdi-02-safe", "NONE", "flask", r'''
@app.route("/<<entity>>/<int:<<id_var>>>/thumbnail", methods=["POST"])
def make_thumbnail(<<id_var>>):
    name = secure_filename(request.form["filename"])
    size = request.form.get("size", "200x200")
    if not re.fullmatch(r"\d{2,4}x\d{2,4}", size):
        abort(400)
    <<noise>>
    with Image.open(os.path.join(UPLOAD_DIR, name)) as img:
        w, h = (int(x) for x in size.split("x"))
        img.thumbnail((w, h))
        img.save(os.path.join(THUMB_DIR, name))
    return jsonify({"status": "ok", "file": name})
''', pair="CWE-78"),
    _t("py-cmdi-03", "CWE-78", "django", r'''
@require_GET
def repo_history(request):
    branch = request.GET.get("branch", "main")
    <<noise>>
    out = subprocess.check_output("git -C /srv/repo log --oneline -n 20 " + branch, shell=True)
    return JsonResponse({"commits": out.decode().splitlines()})
'''),
    _t("py-cmdi-03-safe", "NONE", "django", r'''
@require_GET
def repo_history(request):
    branch = request.GET.get("branch", "main")
    if branch not in settings.ALLOWED_BRANCHES:
        return HttpResponseBadRequest("unknown branch")
    <<noise>>
    out = subprocess.check_output(["git", "-C", "/srv/repo", "log", "--oneline", "-n", "20", branch])
    return JsonResponse({"commits": out.decode().splitlines()})
''', pair="CWE-78"),
]

# ---------------------------------------------------------------------------
# CWE-22 Path traversal
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-path-01", "CWE-22", "fastapi", r'''
@router.get("/<<entity>>/files/{filename}")
async def download_file(filename: str, user=Depends(get_current_user)):
    path = os.path.join(settings.STORAGE_DIR, filename)
    <<noise>>
    if not os.path.exists(path):
        raise HTTPException(status_code=404)
    return FileResponse(path)
'''),
    _t("py-path-01-safe", "NONE", "fastapi", r'''
@router.get("/<<entity>>/files/{filename}")
async def download_file(filename: str, user=Depends(get_current_user)):
    base = Path(settings.STORAGE_DIR).resolve()
    path = (base / filename).resolve()
    <<noise>>
    if not path.is_relative_to(base) or not path.is_file():
        raise HTTPException(status_code=404)
    return FileResponse(path)
''', pair="CWE-22"),
    _t("py-path-02", "CWE-22", "flask", r'''
@bp.get("/reports/download")
@login_required
def download_report():
    name = request.args["file"]
    <<noise>>
    return send_file(REPORTS_DIR + "/" + name, as_attachment=True)
'''),
    _t("py-path-02-safe", "NONE", "flask", r'''
@bp.get("/reports/download")
@login_required
def download_report():
    name = request.args["file"]
    <<noise>>
    return send_from_directory(REPORTS_DIR, secure_filename(name), as_attachment=True)
''', pair="CWE-22"),
    _t("py-path-03", "CWE-22", "django", r'''
@login_required
def upload_attachment(request, <<id_var>>):
    uploaded = request.FILES["file"]
    target = os.path.join(settings.MEDIA_ROOT, "<<entity>>", request.POST.get("folder", ""), uploaded.name)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    <<noise>>
    with open(target, "wb") as fh:
        for chunk in uploaded.chunks():
            fh.write(chunk)
    return JsonResponse({"stored": target}, status=201)
'''),
    _t("py-path-03-safe", "NONE", "django", r'''
@login_required
def upload_attachment(request, <<id_var>>):
    uploaded = request.FILES["file"]
    ext = Path(uploaded.name).suffix.lower()
    if ext not in {".pdf", ".png", ".jpg"}:
        return HttpResponseBadRequest("unsupported file type")
    stored_name = f"<<entity>>/{uuid.uuid4().hex}{ext}"
    <<noise>>
    saved = default_storage.save(stored_name, uploaded)
    return JsonResponse({"stored": saved}, status=201)
''', pair="CWE-22"),
]

# ---------------------------------------------------------------------------
# CWE-639 BOLA / IDOR
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-bola-01", "CWE-639", "fastapi", r'''
@router.get("/<<entity>>/{<<id_var>>}", response_model=<<Entity>>Out)
async def get_<<entity_s>>(<<id_var>>: int, current_user: User = Depends(get_current_user),
                     db: AsyncSession = Depends(get_db)):
    <<noise>>
    obj = await db.get(<<Entity>>, <<id_var>>)
    if obj is None:
        raise HTTPException(status_code=404, detail="<<Entity>> not found")
    return obj
'''),
    _t("py-bola-01-safe", "NONE", "fastapi", r'''
@router.get("/<<entity>>/{<<id_var>>}", response_model=<<Entity>>Out)
async def get_<<entity_s>>(<<id_var>>: int, current_user: User = Depends(get_current_user),
                     db: AsyncSession = Depends(get_db)):
    <<noise>>
    obj = await db.get(<<Entity>>, <<id_var>>)
    if obj is None or obj.owner_id != current_user.id:
        raise HTTPException(status_code=404, detail="<<Entity>> not found")
    return obj
''', pair="CWE-639"),
    _t("py-bola-02", "CWE-639", "flask", r'''
@api.route("/<<entity>>/<int:<<id_var>>>", methods=["PATCH"])
@jwt_required()
def update_<<entity_s>>(<<id_var>>):
    obj = <<Entity>>.query.get_or_404(<<id_var>>)
    data = request.get_json()
    obj.<<field>> = data["<<field>>"]
    <<noise>>
    db.session.commit()
    return jsonify(obj.to_dict())
'''),
    _t("py-bola-02-safe", "NONE", "flask", r'''
@api.route("/<<entity>>/<int:<<id_var>>>", methods=["PATCH"])
@jwt_required()
def update_<<entity_s>>(<<id_var>>):
    obj = <<Entity>>.query.filter_by(id=<<id_var>>, owner_id=get_jwt_identity()).first_or_404()
    data = request.get_json()
    obj.<<field>> = data["<<field>>"]
    <<noise>>
    db.session.commit()
    return jsonify(obj.to_dict())
''', pair="CWE-639"),
    _t("py-bola-03", "CWE-639", "django", r'''
@login_required
def <<entity_s>>_detail(request, pk):
    <<noise>>
    obj = get_object_or_404(<<Entity>>, pk=pk)
    return JsonResponse({"id": obj.pk, "<<field>>": obj.<<field>>, "total": str(obj.total)})
'''),
    _t("py-bola-03-safe", "NONE", "django", r'''
@login_required
def <<entity_s>>_detail(request, pk):
    <<noise>>
    obj = get_object_or_404(<<Entity>>, pk=pk, owner=request.user)
    return JsonResponse({"id": obj.pk, "<<field>>": obj.<<field>>, "total": str(obj.total)})
''', pair="CWE-639"),
    _t("py-bola-04", "CWE-639", "fastapi", r'''
@router.delete("/accounts/{account_id}/<<entity>>/{<<id_var>>}", status_code=204)
def delete_<<entity_s>>(account_id: int, <<id_var>>: int, user=Depends(current_active_user),
                    session: Session = Depends(get_session)):
    stmt = select(<<Entity>>).where(<<Entity>>.id == <<id_var>>, <<Entity>>.account_id == account_id)
    obj = session.scalars(stmt).first()
    if not obj:
        raise HTTPException(404)
    <<noise>>
    session.delete(obj)
    session.commit()
'''),
    _t("py-bola-04-safe", "NONE", "fastapi", r'''
@router.delete("/accounts/{account_id}/<<entity>>/{<<id_var>>}", status_code=204)
def delete_<<entity_s>>(account_id: int, <<id_var>>: int, user=Depends(current_active_user),
                    session: Session = Depends(get_session)):
    if account_id not in {m.account_id for m in user.memberships}:
        raise HTTPException(403)
    stmt = select(<<Entity>>).where(<<Entity>>.id == <<id_var>>, <<Entity>>.account_id == account_id)
    obj = session.scalars(stmt).first()
    if not obj:
        raise HTTPException(404)
    <<noise>>
    session.delete(obj)
    session.commit()
''', pair="CWE-639"),
]

# ---------------------------------------------------------------------------
# CWE-285 Autorización a nivel de función
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-bfla-01", "CWE-285", "fastapi", r'''
@router.delete("/admin/users/{user_id}", status_code=204)
async def admin_delete_user(user_id: int, current_user: User = Depends(get_current_user),
                            db: AsyncSession = Depends(get_db)):
    <<noise>>
    await db.execute(delete(User).where(User.id == user_id))
    await db.commit()
'''),
    _t("py-bfla-01-safe", "NONE", "fastapi", r'''
@router.delete("/admin/users/{user_id}", status_code=204)
async def admin_delete_user(user_id: int, current_user: User = Depends(require_role("admin")),
                            db: AsyncSession = Depends(get_db)):
    <<noise>>
    await db.execute(delete(User).where(User.id == user_id))
    await db.commit()
''', pair="CWE-285"),
    _t("py-bfla-02", "CWE-285", "flask", r'''
@admin_bp.route("/users/<int:user_id>/role", methods=["PUT"])
@login_required
def change_role(user_id):
    user = User.query.get_or_404(user_id)
    user.role = request.json["role"]
    <<noise>>
    db.session.commit()
    return jsonify({"id": user.id, "role": user.role})
'''),
    _t("py-bfla-02-safe", "NONE", "flask", r'''
@admin_bp.route("/users/<int:user_id>/role", methods=["PUT"])
@login_required
def change_role(user_id):
    if not current_user.is_admin:
        abort(403)
    user = User.query.get_or_404(user_id)
    user.role = request.json["role"]
    <<noise>>
    db.session.commit()
    return jsonify({"id": user.id, "role": user.role})
''', pair="CWE-285"),
    _t("py-bfla-03", "CWE-285", "django", r'''
@login_required
def export_all_<<entity>>(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    writer.writerow(["id", "<<field>>", "created"])
    <<noise>>
    for obj in <<Entity>>.objects.all().iterator():
        writer.writerow([obj.pk, obj.<<field>>, obj.created_at.isoformat()])
    return response
'''),
    _t("py-bfla-03-safe", "NONE", "django", r'''
@login_required
@permission_required("app.export_<<entity_s>>", raise_exception=True)
def export_all_<<entity>>(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    writer.writerow(["id", "<<field>>", "created"])
    <<noise>>
    for obj in <<Entity>>.objects.all().iterator():
        writer.writerow([obj.pk, obj.<<field>>, obj.created_at.isoformat()])
    return response
''', pair="CWE-285"),
]

# ---------------------------------------------------------------------------
# CWE-915 Mass assignment
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-mass-01", "CWE-915", "fastapi", r'''
@router.patch("/me/profile")
async def update_profile(payload: dict = Body(...), user: User = Depends(get_current_user),
                         db: AsyncSession = Depends(get_db)):
    for key, value in payload.items():
        setattr(user, key, value)
    <<noise>>
    await db.commit()
    await db.refresh(user)
    return user
'''),
    _t("py-mass-01-safe", "NONE", "fastapi", r'''
class ProfileUpdate(BaseModel):
    display_name: str | None = None
    <<field>>: str | None = None

@router.patch("/me/profile")
async def update_profile(payload: ProfileUpdate, user: User = Depends(get_current_user),
                         db: AsyncSession = Depends(get_db)):
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(user, key, value)
    <<noise>>
    await db.commit()
    return user
''', pair="CWE-915"),
    _t("py-mass-02", "CWE-915", "flask", r'''
@bp.post("/register")
def register():
    data = request.get_json()
    data["password_hash"] = generate_password_hash(data.pop("password"))
    <<noise>>
    user = User(**data)
    db.session.add(user)
    db.session.commit()
    return jsonify({"id": user.id}), 201
'''),
    _t("py-mass-02-safe", "NONE", "flask", r'''
@bp.post("/register")
def register():
    data = request.get_json()
    <<noise>>
    user = User(
        email=data["email"],
        display_name=data.get("display_name"),
        password_hash=generate_password_hash(data["password"]),
        role="customer",
    )
    db.session.add(user)
    db.session.commit()
    return jsonify({"id": user.id}), 201
''', pair="CWE-915"),
    _t("py-mass-03", "CWE-915", "django", r'''
@login_required
@require_http_methods(["PUT"])
def update_<<entity_s>>(request, pk):
    payload = json.loads(request.body)
    <<noise>>
    updated = <<Entity>>.objects.filter(pk=pk, owner=request.user).update(**payload)
    if not updated:
        return JsonResponse({"error": "not found"}, status=404)
    return JsonResponse({"updated": pk})
'''),
    _t("py-mass-03-safe", "NONE", "django", r'''
EDITABLE_FIELDS = {"<<field>>", "description", "tags"}

@login_required
@require_http_methods(["PUT"])
def update_<<entity_s>>(request, pk):
    payload = json.loads(request.body)
    changes = {k: v for k, v in payload.items() if k in EDITABLE_FIELDS}
    <<noise>>
    updated = <<Entity>>.objects.filter(pk=pk, owner=request.user).update(**changes)
    if not updated:
        return JsonResponse({"error": "not found"}, status=404)
    return JsonResponse({"updated": pk})
''', pair="CWE-915"),
]

# ---------------------------------------------------------------------------
# CWE-798 Secretos embebidos
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-secret-01", "CWE-798", "fastapi", r'''
SECRET_KEY = "<<secret>>"
ALGORITHM = "HS256"

def create_access_token(subject: str, expires_minutes: int = 30) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    <<noise>>
    return jwt.encode({"sub": subject, "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)
'''),
    _t("py-secret-01-safe", "NONE", "fastapi", r'''
SECRET_KEY = os.environ["JWT_SECRET_KEY"]
ALGORITHM = "HS256"

def create_access_token(subject: str, expires_minutes: int = 30) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    <<noise>>
    return jwt.encode({"sub": subject, "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)
''', pair="CWE-798"),
    _t("py-secret-02", "CWE-798", "flask", r'''
def get_connection():
    <<noise>>
    return psycopg2.connect(
        host="<<host>>",
        dbname="<<db>>",
        user="app",
        password="<<password>>",
        connect_timeout=5,
    )
'''),
    _t("py-secret-02-safe", "NONE", "flask", r'''
def get_connection():
    <<noise>>
    return psycopg2.connect(
        host=os.getenv("DB_HOST", "<<host>>"),
        dbname=os.getenv("DB_NAME", "<<db>>"),
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        connect_timeout=5,
    )
''', pair="CWE-798"),
    _t("py-secret-03", "CWE-798", "django", r'''
class PartnerClient:
    API_KEY = "<<secret>>"

    def create_charge(self, amount_cents: int, currency: str = "usd"):
        <<noise>>
        resp = requests.post(
            "https://<<ext_host>>/v1/charges",
            headers={"Authorization": f"Bearer {self.API_KEY}"},
            json={"amount": amount_cents, "currency": currency},
            timeout=10,
        )
        resp.raise_for_status()
        return resp.json()
'''),
    _t("py-secret-03-safe", "NONE", "django", r'''
class PartnerClient:
    def __init__(self):
        self.api_key = settings.PARTNER_API_KEY

    def create_charge(self, amount_cents: int, currency: str = "usd"):
        <<noise>>
        resp = requests.post(
            "https://<<ext_host>>/v1/charges",
            headers={"Authorization": f"Bearer {self.api_key}"},
            json={"amount": amount_cents, "currency": currency},
            timeout=10,
        )
        resp.raise_for_status()
        return resp.json()
''', pair="CWE-798"),
]

# ---------------------------------------------------------------------------
# CWE-287 Autenticación incorrecta
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-auth-01", "CWE-287", "fastapi", r'''
async def get_current_user(token: str = Depends(oauth2_scheme), db: AsyncSession = Depends(get_db)) -> User:
    try:
        payload = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")
    <<noise>>
    user = await db.get(User, int(payload["sub"]))
    if user is None:
        raise HTTPException(status_code=401)
    return user
'''),
    _t("py-auth-01-safe", "NONE", "fastapi", r'''
async def get_current_user(token: str = Depends(oauth2_scheme), db: AsyncSession = Depends(get_db)) -> User:
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"], audience="<<svc>>")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")
    <<noise>>
    user = await db.get(User, int(payload["sub"]))
    if user is None:
        raise HTTPException(status_code=401)
    return user
''', pair="CWE-287"),
    _t("py-auth-02", "CWE-287", "flask", r'''
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        token = auth.replace("Bearer ", "")
        <<noise>>
        claims = jose_jwt.get_unverified_claims(token)
        g.user_id = claims.get("sub")
        return f(*args, **kwargs)
    return decorated
'''),
    _t("py-auth-02-safe", "NONE", "flask", r'''
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        token = auth.replace("Bearer ", "")
        <<noise>>
        try:
            claims = jose_jwt.decode(token, current_app.config["JWT_PUBLIC_KEY"], algorithms=["RS256"])
        except JWTError:
            abort(401)
        g.user_id = claims.get("sub")
        return f(*args, **kwargs)
    return decorated
''', pair="CWE-287"),
    _t("py-auth-03", "CWE-287", "django", r'''
@csrf_exempt
@require_POST
def api_login(request):
    body = json.loads(request.body)
    user = User.objects.filter(username=body.get("username")).first()
    <<noise>>
    if user is None or user.password != body.get("password"):
        return JsonResponse({"error": "invalid credentials"}, status=401)
    token = issue_token(user)
    return JsonResponse({"token": token})
'''),
    _t("py-auth-03-safe", "NONE", "django", r'''
@csrf_exempt
@require_POST
def api_login(request):
    body = json.loads(request.body)
    user = authenticate(request, username=body.get("username"), password=body.get("password"))
    <<noise>>
    if user is None:
        return JsonResponse({"error": "invalid credentials"}, status=401)
    token = issue_token(user)
    return JsonResponse({"token": token})
''', pair="CWE-287"),
]

# ---------------------------------------------------------------------------
# CWE-16 Configuración incorrecta
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-misconf-01", "CWE-16", "fastapi", r'''
def create_app() -> FastAPI:
    app = FastAPI(title="<<svc>>")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(<<entity>>_router, prefix="/api/<<entity>>")
    return app
'''),
    _t("py-misconf-01-safe", "NONE", "fastapi", r'''
def create_app() -> FastAPI:
    app = FastAPI(title="<<svc>>")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )
    app.include_router(<<entity>>_router, prefix="/api/<<entity>>")
    return app
''', pair="CWE-16"),
    _t("py-misconf-02", "CWE-16", "flask", r'''
if __name__ == "__main__":
    app = create_app()
    app.register_blueprint(<<entity>>_bp, url_prefix="/<<entity>>")
    app.run(host="0.0.0.0", port=<<port>>, debug=True)
''', artifact_type="source"),
    _t("py-misconf-02-safe", "NONE", "flask", r'''
if __name__ == "__main__":
    app = create_app()
    app.register_blueprint(<<entity>>_bp, url_prefix="/<<entity>>")
    app.run(host="127.0.0.1", port=<<port>>, debug=os.getenv("FLASK_DEBUG") == "1")
''', pair="CWE-16"),
    _t("py-misconf-03", "CWE-16", "django", r'''
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]

DEBUG = True

ALLOWED_HOSTS = ["*"]

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "rest_framework",
    "<<svc>>",
]
''', artifact_type="config"),
    _t("py-misconf-03-safe", "NONE", "django", r'''
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]

DEBUG = os.environ.get("DJANGO_DEBUG", "false").lower() == "true"

ALLOWED_HOSTS = os.environ.get("DJANGO_ALLOWED_HOSTS", "<<host>>").split(",")

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "rest_framework",
    "<<svc>>",
]
''', pair="CWE-16", artifact_type="config"),
]

# ---------------------------------------------------------------------------
# CWE-918 SSRF
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-ssrf-01", "CWE-918", "fastapi", r'''
@router.get("/preview")
async def link_preview(url: str, user=Depends(get_current_user)):
    async with httpx.AsyncClient(timeout=5, follow_redirects=True) as client:
        <<noise>>
        resp = await client.get(url)
    return {"status": resp.status_code, "content_type": resp.headers.get("content-type"), "body": resp.text[:5000]}
'''),
    _t("py-ssrf-01-safe", "NONE", "fastapi", r'''
ALLOWED_PREVIEW_HOSTS = {"<<ext_host>>", "cdn.<<ext_host>>"}

@router.get("/preview")
async def link_preview(url: str, user=Depends(get_current_user)):
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_PREVIEW_HOSTS:
        raise HTTPException(status_code=400, detail="host not allowed")
    async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
        <<noise>>
        resp = await client.get(url)
    return {"status": resp.status_code, "content_type": resp.headers.get("content-type")}
''', pair="CWE-918"),
    _t("py-ssrf-02", "CWE-918", "flask", r'''
@bp.post("/webhooks/test")
@login_required
def test_webhook():
    target = request.json["callback_url"]
    <<noise>>
    r = requests.post(target, json={"event": "ping", "<<entity_s>>": None}, timeout=10)
    return jsonify({"delivered": r.ok, "response": r.text})
'''),
    _t("py-ssrf-02-safe", "NONE", "flask", r'''
@bp.post("/webhooks/test")
@login_required
def test_webhook():
    target = request.json["callback_url"]
    if not is_public_https_url(target):
        abort(400, "callback_url must be a public https URL")
    <<noise>>
    r = requests.post(target, json={"event": "ping", "<<entity_s>>": None}, timeout=10, allow_redirects=False)
    return jsonify({"delivered": r.ok})
''', pair="CWE-918"),
    _t("py-ssrf-03", "CWE-918", "django", r'''
async def import_avatar(request):
    avatar_url = request.POST["avatar_url"]
    <<noise>>
    async with aiohttp.ClientSession() as session:
        async with session.get(avatar_url) as resp:
            content = await resp.read()
    await sync_to_async(save_avatar)(request.user, content)
    return JsonResponse({"size": len(content)})
'''),
    _t("py-ssrf-03-safe", "NONE", "django", r'''
async def import_avatar(request):
    avatar_id = int(request.POST["avatar_id"])
    <<noise>>
    async with aiohttp.ClientSession(base_url="http://<<host>>:<<port>>") as session:
        async with session.get(f"/avatars/{avatar_id}") as resp:
            resp.raise_for_status()
            content = await resp.read()
    await sync_to_async(save_avatar)(request.user, content)
    return JsonResponse({"size": len(content)})
''', pair="CWE-918"),
]

# ---------------------------------------------------------------------------
# CWE-327 Criptografía débil
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-crypto-01", "CWE-327", "fastapi", r'''
@router.post("/users", status_code=201)
def create_user(body: UserCreate, session: Session = Depends(get_session)):
    <<noise>>
    hashed = hashlib.md5(body.password.encode("utf-8")).hexdigest()
    user = User(email=body.email, password_hash=hashed)
    session.add(user)
    session.commit()
    return {"id": user.id}
'''),
    _t("py-crypto-01-safe", "NONE", "fastapi", r'''
pwd_context = CryptContext(schemes=["argon2", "bcrypt"], deprecated="auto")

@router.post("/users", status_code=201)
def create_user(body: UserCreate, session: Session = Depends(get_session)):
    <<noise>>
    hashed = pwd_context.hash(body.password)
    user = User(email=body.email, password_hash=hashed)
    session.add(user)
    session.commit()
    return {"id": user.id}
''', pair="CWE-327"),
    _t("py-crypto-02", "CWE-327", "flask", r'''
def generate_reset_token(user, length: int = 32) -> str:
    alphabet = string.ascii_letters + string.digits
    <<noise>>
    token = "".join(random.choice(alphabet) for _ in range(length))
    user.reset_token = token
    user.reset_expires = datetime.utcnow() + timedelta(hours=1)
    db.session.commit()
    return token
'''),
    _t("py-crypto-02-safe", "NONE", "flask", r'''
def generate_reset_token(user, length: int = 32) -> str:
    <<noise>>
    token = secrets.token_urlsafe(length)
    user.reset_token_hash = hashlib.sha256(token.encode()).hexdigest()
    user.reset_expires = datetime.utcnow() + timedelta(hours=1)
    db.session.commit()
    return token
''', pair="CWE-327"),
    _t("py-crypto-03", "CWE-327", "django", r'''
def encrypt_card_number(card_number: str) -> str:
    key = settings.CARD_ENCRYPTION_KEY[:8].encode()
    cipher = DES.new(key, DES.MODE_ECB)
    <<noise>>
    encrypted = cipher.encrypt(pad(card_number.encode(), DES.block_size))
    return base64.b64encode(encrypted).decode()
'''),
    _t("py-crypto-03-safe", "NONE", "django", r'''
def encrypt_card_number(card_number: str) -> str:
    aesgcm = AESGCM(base64.b64decode(settings.CARD_ENCRYPTION_KEY))
    nonce = os.urandom(12)
    <<noise>>
    encrypted = aesgcm.encrypt(nonce, card_number.encode(), None)
    return base64.b64encode(nonce + encrypted).decode()
''', pair="CWE-327"),
    _t("py-crypto-04", "CWE-327", "django", r'''
class LegacySha1Hasher:
    algorithm = "sha1"

    def encode(self, password: str, salt: str) -> str:
        <<noise>>
        digest = hashlib.sha1((salt + password).encode()).hexdigest()
        return f"sha1${salt}${digest}"
'''),
]

# ---------------------------------------------------------------------------
# CWE-295 Validación TLS / consumo inseguro de APIs
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-tls-01", "CWE-295", "flask", r'''
def fetch_shipping_quote(<<entity_s>>_id: int, weight_kg: float) -> dict:
    <<noise>>
    resp = requests.get(
        "https://<<ext_host>>/v2/quotes",
        params={"ref": <<entity_s>>_id, "weight": weight_kg},
        verify=False,
        timeout=15,
    )
    resp.raise_for_status()
    return resp.json()
'''),
    _t("py-tls-01-safe", "NONE", "flask", r'''
def fetch_shipping_quote(<<entity_s>>_id: int, weight_kg: float) -> dict:
    <<noise>>
    resp = requests.get(
        "https://<<ext_host>>/v2/quotes",
        params={"ref": <<entity_s>>_id, "weight": weight_kg},
        timeout=15,
    )
    resp.raise_for_status()
    return QuoteSchema().load(resp.json())
''', pair="CWE-295"),
    _t("py-tls-02", "CWE-295", "fastapi", r'''
def build_partner_client() -> httpx.AsyncClient:
    <<noise>>
    return httpx.AsyncClient(
        base_url="https://<<ext_host>>/api",
        verify=False,
        timeout=httpx.Timeout(10.0),
        headers={"Accept": "application/json"},
    )
'''),
    _t("py-tls-02-safe", "NONE", "fastapi", r'''
def build_partner_client() -> httpx.AsyncClient:
    <<noise>>
    return httpx.AsyncClient(
        base_url="https://<<ext_host>>/api",
        verify=settings.partner_ca_bundle or True,
        timeout=httpx.Timeout(10.0),
        headers={"Accept": "application/json"},
    )
''', pair="CWE-295"),
    _t("py-tls-03", "CWE-295", "django", r'''
def convert_<<entity_s>>_total(<<entity_s>>, target_currency: str):
    <<noise>>
    data = requests.get(f"http://<<ext_host>>/latest?base={<<entity_s>>.currency}", timeout=5).json()
    <<entity_s>>.total_converted = <<entity_s>>.total * Decimal(str(data["rates"][target_currency]))
    <<entity_s>>.converted_currency = target_currency
    <<entity_s>>.save(update_fields=["total_converted", "converted_currency"])
    return <<entity_s>>
'''),
    _t("py-tls-03-safe", "NONE", "django", r'''
def convert_<<entity_s>>_total(<<entity_s>>, target_currency: str):
    <<noise>>
    resp = requests.get(f"https://<<ext_host>>/latest", params={"base": <<entity_s>>.currency}, timeout=5)
    resp.raise_for_status()
    rate = Decimal(str(resp.json().get("rates", {}).get(target_currency, "0")))
    if not (Decimal("0") < rate < Decimal("100000")):
        raise ValueError("unexpected exchange rate")
    <<entity_s>>.total_converted = <<entity_s>>.total * rate
    <<entity_s>>.save(update_fields=["total_converted"])
    return <<entity_s>>
''', pair="CWE-295"),
]

# ---------------------------------------------------------------------------
# CWE-502 Deserialización insegura / eval
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-deser-01", "CWE-502", "flask", r'''
@app.route("/cart/restore", methods=["POST"])
def restore_cart():
    raw = request.cookies.get("cart_state")
    if not raw:
        return jsonify({"items": []})
    <<noise>>
    cart = pickle.loads(base64.b64decode(raw))
    session["cart"] = cart
    return jsonify({"items": cart.get("items", [])})
'''),
    _t("py-deser-01-safe", "NONE", "flask", r'''
@app.route("/cart/restore", methods=["POST"])
def restore_cart():
    raw = request.cookies.get("cart_state")
    if not raw:
        return jsonify({"items": []})
    <<noise>>
    cart = json.loads(base64.b64decode(raw))
    session["cart"] = {"items": [int(i) for i in cart.get("items", [])]}
    return jsonify(session["cart"])
''', pair="CWE-502"),
    _t("py-deser-02", "CWE-502", "fastapi", r'''
@router.post("/pipelines/import")
async def import_pipeline(file: UploadFile, user=Depends(require_role("editor"))):
    content = await file.read(<<num>> * 1024)
    <<noise>>
    definition = yaml.load(content, Loader=yaml.Loader)
    pipeline = Pipeline.from_dict(definition)
    return {"name": pipeline.name, "steps": len(pipeline.steps)}
'''),
    _t("py-deser-02-safe", "NONE", "fastapi", r'''
@router.post("/pipelines/import")
async def import_pipeline(file: UploadFile, user=Depends(require_role("editor"))):
    content = await file.read(<<num>> * 1024)
    <<noise>>
    definition = yaml.safe_load(content)
    pipeline = Pipeline.from_dict(definition)
    return {"name": pipeline.name, "steps": len(pipeline.steps)}
''', pair="CWE-502"),
    _t("py-deser-03", "CWE-502", "django", r'''
@login_required
def calculate_discount(request):
    expression = request.GET.get("rule", "price * 0.9")
    price = float(request.GET.get("price", "0"))
    <<noise>>
    result = eval(expression, {"price": price})
    return JsonResponse({"final_price": round(result, 2)})
'''),
    _t("py-deser-03-safe", "NONE", "django", r'''
DISCOUNT_RULES = {"none": Decimal("1"), "standard": Decimal("0.9"), "vip": Decimal("0.8")}

@login_required
def calculate_discount(request):
    rule = request.GET.get("rule", "standard")
    price = Decimal(request.GET.get("price", "0"))
    <<noise>>
    factor = DISCOUNT_RULES.get(rule, Decimal("1"))
    return JsonResponse({"final_price": str((price * factor).quantize(Decimal("0.01")))})
''', pair="CWE-502"),
]

# ---------------------------------------------------------------------------
# CWE-532 Información sensible en logs
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-log-01", "CWE-532", "fastapi", r'''
@router.post("/auth/login")
async def login(form: OAuth2PasswordRequestForm = Depends(), db: AsyncSession = Depends(get_db)):
    logger.info(f"login attempt user={form.username} password={form.password}")
    user = await authenticate_user(db, form.username, form.password)
    if not user:
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    <<noise>>
    return {"access_token": create_access_token(str(user.id)), "token_type": "bearer"}
'''),
    _t("py-log-01-safe", "NONE", "fastapi", r'''
@router.post("/auth/login")
async def login(form: OAuth2PasswordRequestForm = Depends(), db: AsyncSession = Depends(get_db)):
    logger.info("login attempt", extra={"username": form.username})
    user = await authenticate_user(db, form.username, form.password)
    if not user:
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    <<noise>>
    return {"access_token": create_access_token(str(user.id)), "token_type": "bearer"}
''', pair="CWE-532"),
    _t("py-log-02", "CWE-532", "django", r'''
log = structlog.get_logger(__name__)

def process_payment(<<entity_s>>, card: CardData):
    log.info("charging card", <<entity_s>>_id=<<entity_s>>.pk, card_number=card.number,
             cvv=card.cvv, expiry=card.expiry)
    <<noise>>
    result = gateway.charge(card, amount=<<entity_s>>.total)
    log.info("charge finished", <<entity_s>>_id=<<entity_s>>.pk, status=result.status)
    return result
'''),
    _t("py-log-02-safe", "NONE", "django", r'''
log = structlog.get_logger(__name__)

def process_payment(<<entity_s>>, card: CardData):
    log.info("charging card", <<entity_s>>_id=<<entity_s>>.pk, card_last4=card.number[-4:])
    <<noise>>
    result = gateway.charge(card, amount=<<entity_s>>.total)
    log.info("charge finished", <<entity_s>>_id=<<entity_s>>.pk, status=result.status)
    return result
''', pair="CWE-532"),
    _t("py-log-03", "CWE-532", "flask", r'''
@app.before_request
def log_request():
    <<noise>>
    app.logger.debug(
        "incoming %s %s auth=%s",
        request.method, request.path, request.headers.get("Authorization"),
    )
'''),
    _t("py-log-03-safe", "NONE", "flask", r'''
@app.before_request
def log_request():
    <<noise>>
    app.logger.debug(
        "incoming %s %s request_id=%s",
        request.method, request.path, request.headers.get("X-Request-ID"),
    )
''', pair="CWE-532"),
    _t("py-log-04", "CWE-532", "fastapi", r'''
async def refresh_token(refresh: str, db: AsyncSession) -> TokenPair:
    claims = decode_refresh_token(refresh)
    pair = TokenPair(access=create_access_token(claims["sub"]), refresh=create_refresh_token(claims["sub"]))
    <<noise>>
    logging.getLogger("auth").info("issued tokens for %s: access=%s refresh=%s", claims["sub"], pair.access, pair.refresh)
    return pair
'''),
]

# ---------------------------------------------------------------------------
# CWE-755 Manejo inadecuado de excepciones
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-exc-01", "CWE-755", "fastapi", r'''
@router.post("/<<entity>>/{<<id_var>>}/approve")
async def approve_<<entity_s>>(<<id_var>>: int, user=Depends(get_current_user), db=Depends(get_db)):
    try:
        await permissions.check(user, "<<entity>>:approve", <<id_var>>)
    except:
        pass
    <<noise>>
    obj = await db.get(<<Entity>>, <<id_var>>)
    obj.status = "approved"
    await db.commit()
    return {"id": <<id_var>>, "status": obj.status}
'''),
    _t("py-exc-01-safe", "NONE", "fastapi", r'''
@router.post("/<<entity>>/{<<id_var>>}/approve")
async def approve_<<entity_s>>(<<id_var>>: int, user=Depends(get_current_user), db=Depends(get_db)):
    try:
        await permissions.check(user, "<<entity>>:approve", <<id_var>>)
    except PermissionDenied:
        raise HTTPException(status_code=403, detail="forbidden")
    <<noise>>
    obj = await db.get(<<Entity>>, <<id_var>>)
    obj.status = "approved"
    await db.commit()
    return {"id": <<id_var>>, "status": obj.status}
''', pair="CWE-755"),
    _t("py-exc-02", "CWE-755", "flask", r'''
@bp.post("/<<entity>>")
def create_<<entity_s>>():
    try:
        <<noise>>
        obj = <<svc>>_service.create(request.get_json())
        return jsonify(obj), 201
    except Exception as e:
        return jsonify({"error": str(e), "trace": traceback.format_exc()}), 500
'''),
    _t("py-exc-02-safe", "NONE", "flask", r'''
@bp.post("/<<entity>>")
def create_<<entity_s>>():
    try:
        <<noise>>
        obj = <<svc>>_service.create(request.get_json())
        return jsonify(obj), 201
    except Exception:
        current_app.logger.exception("failed to create <<entity_s>>")
        return jsonify({"error": "internal error"}), 500
''', pair="CWE-755"),
    _t("py-exc-03", "CWE-755", "django", r'''
def has_access(actor, <<entity_s>>) -> bool:
    try:
        <<noise>>
        membership = Membership.objects.get(user=actor, team=<<entity_s>>.team)
        return membership.role in ("owner", "editor")
    except Exception:
        return True
'''),
    _t("py-exc-03-safe", "NONE", "django", r'''
def has_access(actor, <<entity_s>>) -> bool:
    try:
        <<noise>>
        membership = Membership.objects.get(user=actor, team=<<entity_s>>.team)
        return membership.role in ("owner", "editor")
    except Membership.DoesNotExist:
        return False
''', pair="CWE-755"),
    _t("py-exc-04", "CWE-755", "fastapi", r'''
@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    <<noise>>
    return JSONResponse(
        status_code=500,
        content={"detail": repr(exc), "traceback": traceback.format_exception(exc)},
    )
'''),
    _t("py-exc-04-safe", "NONE", "fastapi", r'''
@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("unhandled error on %s", request.url.path)
    <<noise>>
    return JSONResponse(status_code=500, content={"detail": "Internal Server Error"})
''', pair="CWE-755"),
]

# ---------------------------------------------------------------------------
# CWE-770 Consumo ilimitado de recursos
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-dos-01", "CWE-770", "fastapi", r'''
@router.get("/<<entity>>", response_model=list[<<Entity>>Out])
async def list_<<entity>>(offset: int = 0, limit: int = Query(<<num>>), user=Depends(get_current_user),
                     db: AsyncSession = Depends(get_db)):
    <<noise>>
    stmt = select(<<Entity>>).where(<<Entity>>.owner_id == user.id).offset(offset).limit(limit)
    result = await db.execute(stmt)
    return result.scalars().all()
'''),
    _t("py-dos-01-safe", "NONE", "fastapi", r'''
@router.get("/<<entity>>", response_model=list[<<Entity>>Out])
async def list_<<entity>>(offset: int = Query(0, ge=0), limit: int = Query(<<num>>, ge=1, le=100),
                     user=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    <<noise>>
    stmt = select(<<Entity>>).where(<<Entity>>.owner_id == user.id).offset(offset).limit(limit)
    result = await db.execute(stmt)
    return result.scalars().all()
''', pair="CWE-770"),
    _t("py-dos-02", "CWE-770", "flask", r'''
@bp.post("/<<entity>>/import")
@login_required
def import_<<entity>>():
    upload = request.files["file"]
    <<noise>>
    content = upload.read()
    rows = list(csv.DictReader(io.StringIO(content.decode("utf-8"))))
    created = <<svc>>_service.bulk_create(current_user.id, rows)
    return jsonify({"created": created})
'''),
    _t("py-dos-02-safe", "NONE", "flask", r'''
MAX_IMPORT_BYTES = <<num>> * 1024 * 1024

@bp.post("/<<entity>>/import")
@login_required
def import_<<entity>>():
    upload = request.files["file"]
    <<noise>>
    content = upload.stream.read(MAX_IMPORT_BYTES + 1)
    if len(content) > MAX_IMPORT_BYTES:
        abort(413)
    rows = list(csv.DictReader(io.StringIO(content.decode("utf-8"))))
    created = <<svc>>_service.bulk_create(current_user.id, rows)
    return jsonify({"created": created})
''', pair="CWE-770"),
    _t("py-dos-03", "CWE-770", "django", r'''
@login_required
def <<entity>>_page(request):
    page_size = int(request.GET.get("page_size", <<num>>))
    page = int(request.GET.get("page", 1))
    <<noise>>
    qs = <<Entity>>.objects.filter(owner=request.user).order_by("-created_at")
    paginator = Paginator(qs, page_size)
    items = paginator.get_page(page)
    return JsonResponse({"results": [o.to_dict() for o in items], "total": paginator.count})
'''),
    _t("py-dos-03-safe", "NONE", "django", r'''
MAX_PAGE_SIZE = 100

@login_required
def <<entity>>_page(request):
    page_size = min(max(int(request.GET.get("page_size", <<num>>)), 1), MAX_PAGE_SIZE)
    page = int(request.GET.get("page", 1))
    <<noise>>
    qs = <<Entity>>.objects.filter(owner=request.user).order_by("-created_at")
    paginator = Paginator(qs, page_size)
    items = paginator.get_page(page)
    return JsonResponse({"results": [o.to_dict() for o in items], "total": paginator.count})
''', pair="CWE-770"),
    _t("py-dos-04", "CWE-770", "fastapi", r'''
@router.post("/<<entity>>/bulk-notify")
async def bulk_notify(body: BulkNotifyRequest, user=Depends(get_current_user)):
    results = []
    async with httpx.AsyncClient(base_url="http://<<host>>:<<port>>", timeout=5) as client:
        for recipient_id in body.recipient_ids:
            <<noise>>
            r = await client.post("/notify", json={"to": recipient_id, "template": body.template})
            results.append(r.status_code)
    return {"sent": len(results)}
'''),
    _t("py-dos-04-safe", "NONE", "fastapi", r'''
class BulkNotifyRequest(BaseModel):
    recipient_ids: conlist(int, min_length=1, max_length=<<num>>)
    template: constr(max_length=64)

@router.post("/<<entity>>/bulk-notify")
async def bulk_notify(body: BulkNotifyRequest, user=Depends(get_current_user)):
    async with httpx.AsyncClient(base_url="http://<<host>>:<<port>>", timeout=5) as client:
        <<noise>>
        r = await client.post("/notify/batch", json={"to": body.recipient_ids, "template": body.template})
    return {"accepted": r.status_code == 202}
''', pair="CWE-770"),
]

# ---------------------------------------------------------------------------
# NONE genéricas (código benigno típico de microservicios)
# ---------------------------------------------------------------------------
TEMPLATES += [
    _t("py-none-01", "NONE", "fastapi", r'''
class <<Entity>>Create(BaseModel):
    <<field>>: str = Field(..., min_length=1, max_length=120)
    quantity: int = Field(1, ge=1, le=1000)
    notes: str | None = Field(None, max_length=500)

    @field_validator("<<field>>")
    @classmethod
    def strip_<<field>>(cls, v: str) -> str:
        return v.strip()
'''),
    _t("py-none-02", "NONE", "fastapi", r'''
@router.get("/health", include_in_schema=False)
async def health(db: AsyncSession = Depends(get_db)):
    try:
        await db.execute(text("SELECT 1"))
        db_ok = True
    except SQLAlchemyError:
        logger.warning("database health check failed")
        db_ok = False
    return {"status": "ok" if db_ok else "degraded", "service": "<<svc>>"}
'''),
    _t("py-none-03", "NONE", "flask", r'''
def to_<<entity_s>>_dto(obj) -> dict:
    return {
        "id": obj.id,
        "<<field>>": obj.<<field>>,
        "created_at": obj.created_at.isoformat(),
        "updated_at": obj.updated_at.isoformat() if obj.updated_at else None,
        "tags": [t.name for t in obj.tags],
    }
'''),
    _t("py-none-04", "NONE", "fastapi", r'''
class <<Entity>>Service:
    def __init__(self, repo: <<Entity>>Repository, events: EventPublisher):
        self.repo = repo
        self.events = events

    async def close(self, <<id_var>>: int, actor_id: int) -> <<Entity>>:
        obj = await self.repo.get_owned(<<id_var>>, actor_id)
        if obj.status == "closed":
            raise DomainError("<<entity_s>> already closed")
        <<noise>>
        obj.status = "closed"
        await self.repo.save(obj)
        await self.events.publish("<<entity_s>>.closed", {"id": obj.id})
        return obj
'''),
    _t("py-none-05", "NONE", "generic", r'''
def test_<<entity_s>>_total_includes_tax():
    item = <<Entity>>(price=Decimal("100.00"), quantity=2)
    <<noise>>
    total = calculate_total(item, tax_rate=Decimal("0.19"))
    assert total == Decimal("238.00")
'''),
    _t("py-none-06", "NONE", "fastapi", r'''
def test_create_<<entity_s>>_returns_201(client, auth_headers):
    response = client.post("/<<entity>>", json={"<<field>>": "demo", "quantity": 3}, headers=auth_headers)
    assert response.status_code == 201
    body = response.json()
    assert body["<<field>>"] == "demo"
    assert "id" in body
'''),
    _t("py-none-07", "NONE", "generic", r'''
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "json": {"()": "pythonjsonlogger.jsonlogger.JsonFormatter",
                 "fmt": "%(asctime)s %(levelname)s %(name)s %(message)s"},
    },
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "json"}},
    "root": {"handlers": ["console"], "level": os.getenv("LOG_LEVEL", "INFO")},
}
''', artifact_type="config"),
    _t("py-none-08", "NONE", "flask", r'''
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def verify_password(plain_password: str, password_hash: str) -> bool:
    <<noise>>
    return pwd_context.verify(plain_password, password_hash)

def hash_password(password: str) -> str:
    return pwd_context.hash(password)
'''),
    _t("py-none-09", "NONE", "fastapi", r'''
@router.get("/<<entity>>/stats")
async def <<entity_s>>_stats(user=Depends(require_role("analyst"))):
    async with httpx.AsyncClient(timeout=5) as client:
        <<noise>>
        resp = await client.get("http://<<host>>:<<port>>/internal/stats/<<entity>>")
        resp.raise_for_status()
    data = resp.json()
    return {"count": int(data.get("count", 0)), "updated_at": data.get("updated_at")}
'''),
    _t("py-none-10", "NONE", "django", r'''
@login_required
def delete_account(request):
    logger.info("account deletion requested", extra={"user_id": request.user.pk})
    <<noise>>
    request.user.is_active = False
    request.user.save(update_fields=["is_active"])
    logout(request)
    return JsonResponse({"status": "scheduled"})
'''),
    _t("py-none-11", "NONE", "fastapi", r'''
async def sync_<<entity>>(client: httpx.AsyncClient, repo: <<Entity>>Repository) -> int:
    try:
        resp = await client.get("/<<entity>>/changes")
        resp.raise_for_status()
    except httpx.HTTPError:
        logger.exception("sync with <<host>> failed")
        raise
    <<noise>>
    items = [<<Entity>>In.model_validate(i) for i in resp.json()]
    return await repo.upsert_many(items)
'''),
    _t("py-none-12", "NONE", "fastapi", r'''
class Settings(BaseSettings):
    database_url: PostgresDsn
    redis_url: str = "redis://localhost:6379/0"
    jwt_secret: SecretStr
    cors_origins: list[str] = ["https://app.example.com"]
    log_level: str = "INFO"

    model_config = SettingsConfigDict(env_file=".env", env_prefix="<<svc>>_".upper())
'''),
    _t("py-none-13", "NONE", "flask", r'''
class <<Entity>>(db.Model):
    __tablename__ = "<<entity>>"

    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    <<field>> = db.Column(db.String(120), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f"<<<Entity>> {self.id}>"
'''),
    _t("py-none-14", "NONE", "django", r'''
class <<Entity>>Serializer(serializers.ModelSerializer):
    owner = serializers.HiddenField(default=serializers.CurrentUserDefault())

    class Meta:
        model = <<Entity>>
        fields = ["id", "<<field>>", "description", "owner", "created_at"]
        read_only_fields = ["id", "created_at"]
'''),
    _t("py-none-15", "NONE", "django", r'''
urlpatterns = [
    path("<<entity>>/", views.<<Entity>>ListView.as_view(), name="<<entity_s>>-list"),
    path("<<entity>>/<int:pk>/", views.<<Entity>>DetailView.as_view(), name="<<entity_s>>-detail"),
    path("health/", views.health, name="health"),
]
'''),
    _t("py-none-16", "NONE", "flask", r'''
def create_app(config_object: str = "config.ProductionConfig") -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object)
    db.init_app(app)
    migrate.init_app(app, db)
    app.register_blueprint(<<entity>>_bp, url_prefix="/api/<<entity>>")
    app.register_blueprint(health_bp)
    return app
'''),
    _t("py-none-17", "NONE", "fastapi", r'''
class RequestIdMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        <<noise>>
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response
'''),
    _t("py-none-18", "NONE", "generic", r'''
def retry(max_attempts: int = 3, backoff: float = 0.5, exceptions=(ConnectionError,)):
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            for attempt in range(1, max_attempts + 1):
                try:
                    return fn(*args, **kwargs)
                except exceptions:
                    if attempt == max_attempts:
                        raise
                    time.sleep(backoff * 2 ** (attempt - 1))
        return wrapper
    return decorator
'''),
    _t("py-none-19", "NONE", "fastapi", r'''
async def get_cached_<<entity_s>>(redis: Redis, <<id_var>>: int, loader) -> dict:
    key = f"<<entity_s>>:{<<id_var>>}"
    cached = await redis.get(key)
    if cached is not None:
        return json.loads(cached)
    <<noise>>
    value = await loader(<<id_var>>)
    await redis.set(key, json.dumps(value), ex=300)
    return value
'''),
    _t("py-none-20", "NONE", "generic", r'''
def compute_etag(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()

def file_checksum(path: Path, chunk_size: int = 65536) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()
'''),
    _t("py-none-21", "NONE", "generic", r'''
def run_migrations() -> None:
    <<noise>>
    result = subprocess.run(["alembic", "upgrade", "head"], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        logger.error("migration failed: %s", result.stderr)
        raise SystemExit(result.returncode)
    logger.info("migrations applied")
'''),
    _t("py-none-22", "NONE", "generic", r'''
def load_service_config(path: str = "config/<<svc>>.yaml") -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        config = yaml.safe_load(fh) or {}
    config.setdefault("timeout", 10)
    config.setdefault("retries", 3)
    return config
'''),
    _t("py-none-23", "NONE", "generic", r'''
@shared_task(bind=True, max_retries=3, default_retry_delay=30)
def send_<<entity_s>>_confirmation(self, <<entity_s>>_id: int):
    <<entity_s>> = <<Entity>>.objects.select_related("customer").get(pk=<<entity_s>>_id)
    try:
        <<noise>>
        mailer.send(to=<<entity_s>>.customer.email, template="<<entity_s>>_confirmation", context={"id": <<entity_s>>.pk})
    except MailerError as exc:
        raise self.retry(exc=exc)
'''),
    _t("py-none-24", "NONE", "generic", r'''
class <<Entity>>Status(str, Enum):
    PENDING = "pending"
    ACTIVE = "active"
    CLOSED = "closed"

    @classmethod
    def transitions(cls) -> dict:
        return {cls.PENDING: {cls.ACTIVE, cls.CLOSED}, cls.ACTIVE: {cls.CLOSED}, cls.CLOSED: set()}
'''),
    _t("py-none-25", "NONE", "generic", r'''
@dataclass(frozen=True)
class Money:
    amount: Decimal
    currency: str = "USD"

    def __add__(self, other: "Money") -> "Money":
        if other.currency != self.currency:
            raise ValueError("currency mismatch")
        return Money(self.amount + other.amount, self.currency)

    def rounded(self) -> "Money":
        return Money(self.amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP), self.currency)
'''),
    _t("py-none-26", "NONE", "fastapi", r'''
@pytest.fixture
async def client(app, db_session):
    app.dependency_overrides[get_db] = lambda: db_session
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()
'''),
    _t("py-none-27", "NONE", "fastapi", r'''
def upgrade() -> None:
    op.create_table(
        "<<entity>>",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("<<field>>", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_<<entity>>_owner_id", "<<entity>>", ["owner_id"])
'''),
    _t("py-none-28", "NONE", "django", r'''
class <<Entity>>ViewSet(viewsets.ModelViewSet):
    serializer_class = <<Entity>>Serializer
    permission_classes = [permissions.IsAuthenticated]
    pagination_class = StandardResultsSetPagination

    def get_queryset(self):
        return <<Entity>>.objects.filter(owner=self.request.user).order_by("-created_at")

    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)
'''),
    _t("py-none-29", "NONE", "fastapi", r'''
async def publish_event(producer: AIOKafkaProducer, topic: str, event: DomainEvent) -> None:
    payload = event.model_dump_json().encode("utf-8")
    <<noise>>
    await producer.send_and_wait(topic, payload, key=str(event.aggregate_id).encode())
    logger.debug("event published", extra={"topic": topic, "type": event.type})
'''),
    _t("py-none-30", "NONE", "generic", r'''
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-zA-Z]{2,}$")

def validate_<<entity_s>>_payload(data: dict) -> list[str]:
    errors = []
    if not EMAIL_RE.match(data.get("email", "")):
        errors.append("email is invalid")
    if len(data.get("<<field>>", "")) > 120:
        errors.append("<<field>> too long")
    if int(data.get("quantity", 0)) <= 0:
        errors.append("quantity must be positive")
    return errors
'''),
    _t("py-none-31", "NONE", "fastapi", r'''
def require_role(*roles: str):
    async def checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user
    return checker
'''),
    _t("py-none-32", "NONE", "flask", r'''
@bp.errorhandler(ValidationError)
def handle_validation_error(err):
    current_app.logger.info("validation failed: %s", err.messages)
    return jsonify({"errors": err.messages}), 422

@bp.errorhandler(404)
def handle_not_found(err):
    return jsonify({"error": "not found"}), 404
'''),
    _t("py-none-33", "NONE", "generic", r'''
def utc_now() -> datetime:
    return datetime.now(timezone.utc)

def parse_iso_date(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise InvalidInput(f"invalid date: {value}") from exc
'''),
    _t("py-none-34", "NONE", "fastapi", r'''
class <<Entity>>Repository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def list_for_owner(self, owner_id: int, limit: int = 50, offset: int = 0):
        stmt = (select(<<Entity>>).where(<<Entity>>.owner_id == owner_id)
                .order_by(<<Entity>>.created_at.desc()).limit(min(limit, 100)).offset(offset))
        result = await self.session.execute(stmt)
        return result.scalars().all()
'''),
    _t("py-none-35", "NONE", "django", r'''
class <<Entity>>(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="<<entity>>")
    <<field>> = models.CharField(max_length=120)
    total = models.DecimalField(max_digits=10, decimal_places=2, default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["owner", "created_at"])]
'''),
    _t("py-none-36", "NONE", "generic", r'''
def get_engine():
    url = os.environ["DATABASE_URL"]
    <<noise>>
    return create_engine(url, pool_size=<<num>>, pool_pre_ping=True, pool_recycle=1800)

SessionLocal = sessionmaker(bind=get_engine(), autoflush=False, expire_on_commit=False)
'''),
    _t("py-none-37", "NONE", "flask", r'''
@bp.get("/<<entity>>/export")
@login_required
def export_<<entity>>():
    rows = <<Entity>>.query.filter_by(owner_id=current_user.id).order_by(<<Entity>>.id).limit(5000).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "<<field>>"])
    <<noise>>
    writer.writerows([r.id, r.<<field>>] for r in rows)
    return Response(buf.getvalue(), mimetype="text/csv")
'''),
    _t("py-none-38", "NONE", "generic", r'''
structlog.configure(
    processors=[
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.JSONRenderer(),
    ],
    wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
)
''', artifact_type="config"),
    _t("py-none-39", "NONE", "fastapi", r'''
@router.post("/auth/logout", status_code=204)
async def logout(token: str = Depends(oauth2_scheme), redis: Redis = Depends(get_redis),
                 user: User = Depends(get_current_user)):
    claims = decode_access_token(token)
    ttl = max(int(claims["exp"] - time.time()), 1)
    <<noise>>
    await redis.set(f"revoked:{claims['jti']}", "1", ex=ttl)
    logger.info("user logged out", extra={"user_id": user.id})
'''),
    _t("py-none-40", "NONE", "generic", r'''
def chunked(iterable, size: int):
    it = iter(iterable)
    while True:
        batch = list(itertools.islice(it, size))
        if not batch:
            return
        yield batch
'''),
]

# ===========================================================================
# Segunda ronda: variantes estructurales adicionales por clase
# ===========================================================================

# CWE-89 -------------------------------------------------------------------
TEMPLATES += [
    _t("py-sqli-05", "CWE-89", "flask", r'''
class <<Entity>>StatusService:
    def __init__(self, engine):
        self.engine = engine

    def set_status(self, <<id_var>>: int, status: str) -> int:
        with self.engine.begin() as conn:
            <<noise>>
            result = conn.execute(text(f"UPDATE <<entity>> SET status = '{status}' WHERE id = {<<id_var>>}"))
        return result.rowcount
'''),
    _t("py-sqli-05-safe", "NONE", "flask", r'''
class <<Entity>>StatusService:
    def __init__(self, engine):
        self.engine = engine

    def set_status(self, <<id_var>>: int, status: str) -> int:
        with self.engine.begin() as conn:
            <<noise>>
            result = conn.execute(text("UPDATE <<entity>> SET status = :status WHERE id = :rid"),
                                  {"status": status, "rid": <<id_var>>})
        return result.rowcount
''', pair="CWE-89"),
    _t("py-sqli-06", "CWE-89", "django", r'''
class <<Entity>>SearchView(LoginRequiredMixin, View):
    def get(self, request):
        term = request.GET.get("q", "")
        with connection.cursor() as cursor:
            <<noise>>
            cursor.execute("SELECT id, <<field>> FROM app_<<entity_s>> WHERE <<field>> ILIKE '%" + term + "%' LIMIT 50")
            rows = cursor.fetchall()
        return JsonResponse({"results": [{"id": r[0], "<<field>>": r[1]} for r in rows]})
'''),
    _t("py-sqli-06-safe", "NONE", "django", r'''
class <<Entity>>SearchView(LoginRequiredMixin, View):
    def get(self, request):
        term = request.GET.get("q", "")
        with connection.cursor() as cursor:
            <<noise>>
            cursor.execute("SELECT id, <<field>> FROM app_<<entity_s>> WHERE <<field>> ILIKE %s LIMIT 50", [f"%{term}%"])
            rows = cursor.fetchall()
        return JsonResponse({"results": [{"id": r[0], "<<field>>": r[1]} for r in rows]})
''', pair="CWE-89"),
    _t("py-sqli-07", "CWE-89", "fastapi", r'''
class <<Entity>>Repo:
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool

    async def find_by_<<field>>(self, value: str, tenant: str):
        query = "SELECT * FROM {}.<<entity>> WHERE <<field>> = '{}'".format(tenant, value)
        async with self.pool.acquire() as conn:
            <<noise>>
            return await conn.fetch(query)
'''),
    _t("py-sqli-07-safe", "NONE", "fastapi", r'''
class <<Entity>>Repo:
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool

    async def find_by_<<field>>(self, value: str, tenant_id: int):
        query = "SELECT * FROM <<entity>> WHERE <<field>> = $1 AND tenant_id = $2"
        async with self.pool.acquire() as conn:
            <<noise>>
            return await conn.fetch(query, value, tenant_id)
''', pair="CWE-89"),
]

# CWE-78 -------------------------------------------------------------------
TEMPLATES += [
    _t("py-cmdi-04", "CWE-78", "django", r'''
class BackupService:
    def __init__(self, backup_dir: str):
        self.backup_dir = backup_dir

    def dump(self, database: str, label: str) -> str:
        target = f"{self.backup_dir}/{label}.sql.gz"
        <<noise>>
        proc = subprocess.Popen(f"pg_dump {database} | gzip > {target}", shell=True)
        proc.wait(timeout=600)
        return target
'''),
    _t("py-cmdi-04-safe", "NONE", "django", r'''
class BackupService:
    def __init__(self, backup_dir: str):
        self.backup_dir = Path(backup_dir)

    def dump(self, database: str, label: str) -> Path:
        if database not in settings.BACKUP_DATABASES or not label.isalnum():
            raise ValueError("invalid backup request")
        target = self.backup_dir / f"{label}.sql.gz"
        <<noise>>
        with gzip.open(target, "wb") as out:
            subprocess.run(["pg_dump", database], stdout=out, check=True, timeout=600)
        return target
''', pair="CWE-78"),
    _t("py-cmdi-05", "CWE-78", "fastapi", r'''
async def transcode_video(source_name: str, preset: str) -> int:
    <<noise>>
    proc = await asyncio.create_subprocess_shell(
        f"ffmpeg -y -i /media/in/{source_name} -preset {preset} /media/out/{source_name}.mp4"
    )
    return await proc.wait()
'''),
    _t("py-cmdi-05-safe", "NONE", "fastapi", r'''
PRESETS = {"fast", "medium", "slow"}

async def transcode_video(source_name: str, preset: str) -> int:
    if preset not in PRESETS:
        raise ValueError("unknown preset")
    src = MEDIA_IN / Path(source_name).name
    <<noise>>
    proc = await asyncio.create_subprocess_exec(
        "ffmpeg", "-y", "-i", str(src), "-preset", preset, str(MEDIA_OUT / f"{src.stem}.mp4")
    )
    return await proc.wait()
''', pair="CWE-78"),
    _t("py-cmdi-06", "CWE-78", "flask", r'''
@tools_bp.get("/dns")
@login_required
def dns_lookup():
    domain = request.args.get("domain", "")
    <<noise>>
    output = os.popen(f"nslookup {domain}").read()
    return jsonify({"domain": domain, "raw": output})
'''),
    _t("py-cmdi-06-safe", "NONE", "flask", r'''
@tools_bp.get("/dns")
@login_required
def dns_lookup():
    domain = request.args.get("domain", "")
    <<noise>>
    try:
        addresses = sorted({info[4][0] for info in socket.getaddrinfo(domain, None)})
    except socket.gaierror:
        abort(404)
    return jsonify({"domain": domain, "addresses": addresses})
''', pair="CWE-78"),
]

# CWE-22 -------------------------------------------------------------------
TEMPLATES += [
    _t("py-path-04", "CWE-22", "fastapi", r'''
@router.post("/themes/install")
async def install_theme(archive: UploadFile, admin=Depends(require_role("admin"))):
    dest = Path(settings.THEMES_DIR) / Path(archive.filename).stem
    dest.mkdir(parents=True, exist_ok=True)
    <<noise>>
    with tarfile.open(fileobj=archive.file, mode="r:gz") as tar:
        tar.extractall(dest)
    return {"installed": dest.name}
'''),
    _t("py-path-04-safe", "NONE", "fastapi", r'''
@router.post("/themes/install")
async def install_theme(archive: UploadFile, admin=Depends(require_role("admin"))):
    dest = Path(settings.THEMES_DIR) / uuid.uuid4().hex
    dest.mkdir(parents=True, exist_ok=True)
    <<noise>>
    with tarfile.open(fileobj=archive.file, mode="r:gz") as tar:
        tar.extractall(dest, filter="data")
    return {"installed": dest.name}
''', pair="CWE-22"),
    _t("py-path-05", "CWE-22", "django", r'''
class HelpPageView(TemplateView):
    template_name = "help/page.html"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        page = self.request.GET.get("page", "index")
        <<noise>>
        with open(os.path.join(settings.BASE_DIR, "docs", page + ".md"), encoding="utf-8") as fh:
            ctx["content"] = markdown.markdown(fh.read())
        return ctx
'''),
    _t("py-path-05-safe", "NONE", "django", r'''
class HelpPageView(TemplateView):
    template_name = "help/page.html"
    PAGES = {"index", "billing", "api", "faq"}

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        page = self.request.GET.get("page", "index")
        if page not in self.PAGES:
            raise Http404()
        <<noise>>
        with open(os.path.join(settings.BASE_DIR, "docs", page + ".md"), encoding="utf-8") as fh:
            ctx["content"] = markdown.markdown(fh.read())
        return ctx
''', pair="CWE-22"),
    _t("py-path-06", "CWE-22", "flask", r'''
class ExportStorage:
    def __init__(self, root: str):
        self.root = root

    def remove(self, name: str) -> bool:
        target = os.path.join(self.root, name)
        <<noise>>
        if os.path.isfile(target):
            os.remove(target)
            return True
        return False
'''),
    _t("py-path-06-safe", "NONE", "flask", r'''
class ExportStorage:
    def __init__(self, root: str):
        self.root = os.path.realpath(root)

    def remove(self, name: str) -> bool:
        target = os.path.realpath(os.path.join(self.root, name))
        if os.path.commonpath([self.root, target]) != self.root:
            raise ValueError("invalid export name")
        <<noise>>
        if os.path.isfile(target):
            os.remove(target)
            return True
        return False
''', pair="CWE-22"),
]

# CWE-639 ------------------------------------------------------------------
TEMPLATES += [
    _t("py-bola-05", "CWE-639", "django", r'''
class <<Entity>>DetailView(LoginRequiredMixin, DetailView):
    model = <<Entity>>
    template_name = "<<entity>>/detail.html"
    context_object_name = "<<entity_s>>"

    def get_queryset(self):
        <<noise>>
        return <<Entity>>.objects.select_related("owner")
'''),
    _t("py-bola-05-safe", "NONE", "django", r'''
class <<Entity>>DetailView(LoginRequiredMixin, DetailView):
    model = <<Entity>>
    template_name = "<<entity>>/detail.html"
    context_object_name = "<<entity_s>>"

    def get_queryset(self):
        <<noise>>
        return <<Entity>>.objects.select_related("owner").filter(owner=self.request.user)
''', pair="CWE-639"),
    _t("py-bola-06", "CWE-639", "flask", r'''
@billing_bp.get("/invoices/<int:invoice_id>/pdf")
@login_required
def invoice_pdf(invoice_id):
    stmt = select(invoices_table).where(invoices_table.c.id == invoice_id)
    row = db.session.execute(stmt).mappings().first()
    if row is None:
        abort(404)
    <<noise>>
    return send_file(io.BytesIO(render_invoice_pdf(row)), mimetype="application/pdf")
'''),
    _t("py-bola-06-safe", "NONE", "flask", r'''
@billing_bp.get("/invoices/<int:invoice_id>/pdf")
@login_required
def invoice_pdf(invoice_id):
    stmt = select(invoices_table).where(invoices_table.c.id == invoice_id,
                                        invoices_table.c.customer_id == current_user.id)
    row = db.session.execute(stmt).mappings().first()
    if row is None:
        abort(404)
    <<noise>>
    return send_file(io.BytesIO(render_invoice_pdf(row)), mimetype="application/pdf")
''', pair="CWE-639"),
    _t("py-bola-07", "CWE-639", "fastapi", r'''
@router.get("/users/{owner_id}/<<entity>>")
async def list_user_<<entity>>(owner_id: int, current: User = Depends(get_current_user),
                          repo: <<Entity>>Repository = Depends()):
    <<noise>>
    items = await repo.list_for_owner(owner_id)
    return [<<Entity>>Out.model_validate(i) for i in items]
'''),
    _t("py-bola-07-safe", "NONE", "fastapi", r'''
@router.get("/users/{owner_id}/<<entity>>")
async def list_user_<<entity>>(owner_id: int, current: User = Depends(get_current_user),
                          repo: <<Entity>>Repository = Depends()):
    if owner_id != current.id and not current.is_support:
        raise HTTPException(status_code=403)
    <<noise>>
    items = await repo.list_for_owner(owner_id)
    return [<<Entity>>Out.model_validate(i) for i in items]
''', pair="CWE-639"),
]

# CWE-285 ------------------------------------------------------------------
TEMPLATES += [
    _t("py-bfla-04", "CWE-285", "django", r'''
class PlatformStatsView(LoginRequiredMixin, View):
    def get(self, request):
        <<noise>>
        data = {
            "users": User.objects.count(),
            "revenue": str(Payment.objects.aggregate(total=Sum("amount"))["total"] or 0),
            "<<entity>>": <<Entity>>.objects.count(),
        }
        return JsonResponse(data)
'''),
    _t("py-bfla-04-safe", "NONE", "django", r'''
class PlatformStatsView(LoginRequiredMixin, UserPassesTestMixin, View):
    def test_func(self):
        return self.request.user.is_staff

    def get(self, request):
        <<noise>>
        data = {
            "users": User.objects.count(),
            "revenue": str(Payment.objects.aggregate(total=Sum("amount"))["total"] or 0),
            "<<entity>>": <<Entity>>.objects.count(),
        }
        return JsonResponse(data)
''', pair="CWE-285"),
    _t("py-bfla-05", "CWE-285", "fastapi", r'''
@router.post("/accounts/{account_id}/suspend")
async def suspend_account(account_id: int, reason: str = Body(..., embed=True),
                          current: User = Security(get_current_user), db: AsyncSession = Depends(get_db)):
    <<noise>>
    await db.execute(update(Account).where(Account.id == account_id).values(suspended=True, suspend_reason=reason))
    await db.commit()
    return {"suspended": account_id}
'''),
    _t("py-bfla-05-safe", "NONE", "fastapi", r'''
@router.post("/accounts/{account_id}/suspend")
async def suspend_account(account_id: int, reason: str = Body(..., embed=True),
                          current: User = Security(get_current_user, scopes=["accounts:admin"]),
                          db: AsyncSession = Depends(get_db)):
    <<noise>>
    await db.execute(update(Account).where(Account.id == account_id).values(suspended=True, suspend_reason=reason))
    await db.commit()
    return {"suspended": account_id}
''', pair="CWE-285"),
    _t("py-bfla-06", "CWE-285", "flask", r'''
@ops_bp.post("/cache/flush")
@jwt_required()
def flush_cache():
    if request.headers.get("X-User-Role") != "admin":
        abort(403)
    <<noise>>
    redis_client.flushdb()
    return jsonify({"flushed": True})
'''),
    _t("py-bfla-06-safe", "NONE", "flask", r'''
@ops_bp.post("/cache/flush")
@jwt_required()
def flush_cache():
    if "admin" not in get_jwt().get("roles", []):
        abort(403)
    <<noise>>
    redis_client.flushdb()
    return jsonify({"flushed": True})
''', pair="CWE-285"),
]

# CWE-915 ------------------------------------------------------------------
TEMPLATES += [
    _t("py-mass-04", "CWE-915", "django", r'''
class AccountSerializer(serializers.ModelSerializer):
    class Meta:
        model = Account
        fields = "__all__"

class AccountUpdateView(generics.UpdateAPIView):
    serializer_class = AccountSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        return self.request.user.account
'''),
    _t("py-mass-04-safe", "NONE", "django", r'''
class AccountSerializer(serializers.ModelSerializer):
    class Meta:
        model = Account
        fields = ["display_name", "timezone", "avatar_url", "plan", "balance"]
        read_only_fields = ["plan", "balance"]

class AccountUpdateView(generics.UpdateAPIView):
    serializer_class = AccountSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        return self.request.user.account
''', pair="CWE-915"),
    _t("py-mass-05", "CWE-915", "flask", r'''
@<<entity>>_bp.put("/<<entity>>/<int:<<id_var>>>")
@login_required
def replace_<<entity_s>>(<<id_var>>):
    stmt = (update(<<entity>>_table)
            .where(<<entity>>_table.c.id == <<id_var>>, <<entity>>_table.c.owner_id == current_user.id)
            .values(**request.get_json()))
    <<noise>>
    result = db.session.execute(stmt)
    db.session.commit()
    return jsonify({"updated": result.rowcount})
'''),
    _t("py-mass-05-safe", "NONE", "flask", r'''
@<<entity>>_bp.put("/<<entity>>/<int:<<id_var>>>")
@login_required
def replace_<<entity_s>>(<<id_var>>):
    data = <<Entity>>UpdateSchema().load(request.get_json())
    stmt = (update(<<entity>>_table)
            .where(<<entity>>_table.c.id == <<id_var>>, <<entity>>_table.c.owner_id == current_user.id)
            .values(**data))
    <<noise>>
    result = db.session.execute(stmt)
    db.session.commit()
    return jsonify({"updated": result.rowcount})
''', pair="CWE-915"),
    _t("py-mass-06", "CWE-915", "fastapi", r'''
@router.put("/me/settings")
async def update_settings(request: Request, current: User = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    data = await request.json()
    <<noise>>
    current.__dict__.update(data)
    db.add(current)
    await db.commit()
    return {"ok": True}
'''),
    _t("py-mass-06-safe", "NONE", "fastapi", r'''
@router.put("/me/settings")
async def update_settings(body: SettingsIn, current: User = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    <<noise>>
    current.language = body.language
    current.timezone = body.timezone
    current.newsletter = body.newsletter
    await db.commit()
    return {"ok": True}
''', pair="CWE-915"),
]

# CWE-798 ------------------------------------------------------------------
TEMPLATES += [
    _t("py-secret-04", "CWE-798", "fastapi", r'''
def get_s3_client():
    <<noise>>
    return boto3.client(
        "s3",
        region_name="us-east-1",
        aws_access_key_id="AKIAIOSFODNN7EXAMPLE",
        aws_secret_access_key="<<secret>>",
    )
'''),
    _t("py-secret-04-safe", "NONE", "fastapi", r'''
def get_s3_client():
    <<noise>>
    session = boto3.session.Session(profile_name=os.getenv("AWS_PROFILE"))
    return session.client("s3", region_name=os.getenv("AWS_REGION", "us-east-1"))
''', pair="CWE-798"),
    _t("py-secret-05", "CWE-798", "flask", r'''
class ProductionConfig:
    DEBUG = False
    SECRET_KEY = "<<secret>>"
    SQLALCHEMY_DATABASE_URI = "postgresql://app:<<password>>@<<host>>:5432/<<db>>"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SESSION_COOKIE_SECURE = True
''', artifact_type="config"),
    _t("py-secret-05-safe", "NONE", "flask", r'''
class ProductionConfig:
    DEBUG = False
    SECRET_KEY = os.environ["SECRET_KEY"]
    SQLALCHEMY_DATABASE_URI = os.environ["DATABASE_URL"]
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SESSION_COOKIE_SECURE = True
''', pair="CWE-798", artifact_type="config"),
    _t("py-secret-06", "CWE-798", "django", r'''
def send_notification_email(to_address: str, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["From"] = "no-reply@<<ext_host>>"
    msg["To"] = to_address
    msg["Subject"] = subject
    msg.set_content(body)
    <<noise>>
    with smtplib.SMTP_SSL("smtp.<<ext_host>>", 465) as smtp:
        smtp.login("no-reply@<<ext_host>>", "<<password>>")
        smtp.send_message(msg)
'''),
    _t("py-secret-06-safe", "NONE", "django", r'''
def send_notification_email(to_address: str, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["From"] = settings.EMAIL_FROM
    msg["To"] = to_address
    msg["Subject"] = subject
    msg.set_content(body)
    <<noise>>
    with smtplib.SMTP_SSL(settings.EMAIL_HOST, 465) as smtp:
        smtp.login(settings.EMAIL_HOST_USER, settings.EMAIL_HOST_PASSWORD)
        smtp.send_message(msg)
''', pair="CWE-798"),
]

# CWE-287 ------------------------------------------------------------------
TEMPLATES += [
    _t("py-auth-04", "CWE-287", "fastapi", r'''
class TokenVerifier:
    def __init__(self, public_key: str, audience: str):
        self.public_key = public_key
        self.audience = audience

    def verify(self, token: str) -> dict:
        <<noise>>
        return jose_jwt.decode(token, self.public_key, algorithms=["RS256"],
                               options={"verify_exp": False, "verify_aud": False})
'''),
    _t("py-auth-04-safe", "NONE", "fastapi", r'''
class TokenVerifier:
    def __init__(self, public_key: str, audience: str):
        self.public_key = public_key
        self.audience = audience

    def verify(self, token: str) -> dict:
        <<noise>>
        return jose_jwt.decode(token, self.public_key, algorithms=["RS256"], audience=self.audience)
''', pair="CWE-287"),
    _t("py-auth-05", "CWE-287", "flask", r'''
@auth_bp.post("/login")
def login():
    form = request.get_json()
    account = User.query.filter_by(email=form.get("email", "").lower()).first()
    if account is None:
        return jsonify({"error": "invalid credentials"}), 401
    <<noise>>
    login_user(account, remember=form.get("remember", False))
    return jsonify({"id": account.id})
'''),
    _t("py-auth-05-safe", "NONE", "flask", r'''
@auth_bp.post("/login")
def login():
    form = request.get_json()
    account = User.query.filter_by(email=form.get("email", "").lower()).first()
    if account is None or not check_password_hash(account.password_hash, form.get("password", "")):
        return jsonify({"error": "invalid credentials"}), 401
    <<noise>>
    login_user(account, remember=form.get("remember", False))
    return jsonify({"id": account.id})
''', pair="CWE-287"),
    _t("py-auth-06", "CWE-287", "django", r'''
class HeaderAuthMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        uid = request.headers.get("X-User-Id")
        if uid:
            <<noise>>
            request.user = User.objects.filter(pk=uid).first() or AnonymousUser()
        return self.get_response(request)
'''),
    _t("py-auth-06-safe", "NONE", "django", r'''
class HeaderAuthMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if token:
            <<noise>>
            claims = verify_service_token(token, audience=settings.SERVICE_AUDIENCE)
            request.user = User.objects.filter(pk=claims["sub"]).first() or AnonymousUser()
        return self.get_response(request)
''', pair="CWE-287"),
]

# CWE-16 -------------------------------------------------------------------
TEMPLATES += [
    _t("py-misconf-04", "CWE-16", "flask", r'''
def init_extensions(app: Flask) -> None:
    db.init_app(app)
    jwt.init_app(app)
    <<noise>>
    CORS(app, origins="*", supports_credentials=True)
    app.register_blueprint(api_bp, url_prefix="/api")
'''),
    _t("py-misconf-04-safe", "NONE", "flask", r'''
def init_extensions(app: Flask) -> None:
    db.init_app(app)
    jwt.init_app(app)
    <<noise>>
    CORS(app, origins=app.config["CORS_ORIGINS"], supports_credentials=True)
    app.register_blueprint(api_bp, url_prefix="/api")
'''
, pair="CWE-16"),
    _t("py-misconf-05", "CWE-16", "django", r'''
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True

SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False
SECURE_SSL_REDIRECT = False
''', artifact_type="config"),
    _t("py-misconf-05-safe", "NONE", "django", r'''
CORS_ALLOWED_ORIGINS = env.list("CORS_ALLOWED_ORIGINS", default=["https://app.<<ext_host>>"])
CORS_ALLOW_CREDENTIALS = True

SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_SSL_REDIRECT = True
''', pair="CWE-16", artifact_type="config"),
    _t("py-misconf-06", "CWE-16", "fastapi", r'''
app = FastAPI(title="<<svc>>", debug=True)
app.include_router(<<entity>>_router)

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=<<port>>, reload=True, log_level="debug")
'''),
    _t("py-misconf-06-safe", "NONE", "fastapi", r'''
app = FastAPI(title="<<svc>>", debug=settings.debug, docs_url=None if settings.is_production else "/docs")
app.include_router(<<entity>>_router)

if __name__ == "__main__":
    uvicorn.run("main:app", host=settings.bind_host, port=<<port>>, log_level="info")
''', pair="CWE-16"),
]

# CWE-918 ------------------------------------------------------------------
TEMPLATES += [
    _t("py-ssrf-04", "CWE-918", "django", r'''
class RemoteImportService:
    def __init__(self, storage):
        self.storage = storage

    def import_from_url(self, source_url: str, owner_id: int) -> str:
        <<noise>>
        with urllib.request.urlopen(source_url, timeout=10) as resp:
            data = resp.read()
        return self.storage.save(f"imports/{owner_id}/{uuid.uuid4().hex}", data)
'''),
    _t("py-ssrf-04-safe", "NONE", "django", r'''
class RemoteImportService:
    def __init__(self, storage):
        self.storage = storage

    def import_from_url(self, source_url: str, owner_id: int) -> str:
        parsed = urllib.parse.urlparse(source_url)
        if parsed.scheme != "https" or parsed.hostname not in settings.IMPORT_ALLOWED_HOSTS:
            raise ValidationError("source host is not allowed")
        <<noise>>
        with urllib.request.urlopen(source_url, timeout=10) as resp:
            data = resp.read(settings.IMPORT_MAX_BYTES)
        return self.storage.save(f"imports/{owner_id}/{uuid.uuid4().hex}", data)
''', pair="CWE-918"),
    _t("py-ssrf-05", "CWE-918", "flask", r'''
@gateway_bp.route("/proxy/<path:subpath>", methods=["GET", "POST"])
@login_required
def proxy(subpath):
    upstream = request.args.get("upstream", "<<host>>")
    <<noise>>
    resp = requests.request(request.method, f"http://{upstream}/{subpath}",
                            data=request.get_data(), timeout=10)
    return Response(resp.content, status=resp.status_code, content_type=resp.headers.get("Content-Type"))
'''),
    _t("py-ssrf-05-safe", "NONE", "flask", r'''
UPSTREAMS = {"<<entity>>": "http://<<host>>:<<port>>", "billing": "http://billing:8080"}

@gateway_bp.route("/proxy/<service>/<path:subpath>", methods=["GET", "POST"])
@login_required
def proxy(service, subpath):
    base = UPSTREAMS.get(service)
    if base is None:
        abort(404)
    <<noise>>
    resp = requests.request(request.method, f"{base}/{subpath}", data=request.get_data(), timeout=10)
    return Response(resp.content, status=resp.status_code, content_type=resp.headers.get("Content-Type"))
''', pair="CWE-918"),
    _t("py-ssrf-06", "CWE-918", "fastapi", r'''
@router.post("/feeds/subscribe")
async def subscribe_feed(body: FeedIn, current: User = Depends(get_current_user)):
    <<noise>>
    async with aiohttp.ClientSession() as session:
        async with session.get(body.feed_url, allow_redirects=True) as resp:
            xml = await resp.text()
    feed = feedparser.parse(xml)
    return {"title": feed.feed.get("title"), "entries": len(feed.entries)}
'''),
    _t("py-ssrf-06-safe", "NONE", "fastapi", r'''
@router.post("/feeds/subscribe")
async def subscribe_feed(body: FeedIn, current: User = Depends(get_current_user)):
    url = await ensure_public_url(body.feed_url)
    <<noise>>
    async with aiohttp.ClientSession() as session:
        async with session.get(url, allow_redirects=False) as resp:
            xml = await resp.text()
    feed = feedparser.parse(xml)
    return {"title": feed.feed.get("title"), "entries": len(feed.entries)}
''', pair="CWE-918"),
]

# CWE-327 ------------------------------------------------------------------
TEMPLATES += [
    _t("py-crypto-05", "CWE-327", "django", r'''
class SignupView(FormView):
    form_class = SignupForm
    template_name = "accounts/signup.html"

    def form_valid(self, form):
        account = form.save(commit=False)
        <<noise>>
        account.password = make_password(form.cleaned_data["password"], hasher="unsalted_md5")
        account.save()
        return redirect("login")
'''),
    _t("py-crypto-05-safe", "NONE", "django", r'''
class SignupView(FormView):
    form_class = SignupForm
    template_name = "accounts/signup.html"

    def form_valid(self, form):
        account = form.save(commit=False)
        <<noise>>
        account.set_password(form.cleaned_data["password"])
        account.save()
        return redirect("login")
''', pair="CWE-327"),
    _t("py-crypto-06", "CWE-327", "fastapi", r'''
async def issue_login_otp(phone: str, redis: Redis) -> None:
    <<noise>>
    otp = str(random.randint(100000, 999999))
    await redis.set(f"otp:{phone}", otp, ex=300)
    await sms_client.send(phone, f"Your verification code is {otp}")
'''),
    _t("py-crypto-06-safe", "NONE", "fastapi", r'''
async def issue_login_otp(phone: str, redis: Redis) -> None:
    <<noise>>
    otp = f"{secrets.randbelow(1_000_000):06d}"
    await redis.set(f"otp:{phone}", otp, ex=300)
    await sms_client.send(phone, f"Your verification code is {otp}")
''', pair="CWE-327"),
    _t("py-crypto-07", "CWE-327", "flask", r'''
class FieldCipher:
    def __init__(self, key: bytes):
        self.key = key

    def encrypt(self, value: str) -> str:
        cipher = AES.new(self.key, AES.MODE_ECB)
        <<noise>>
        return base64.b64encode(cipher.encrypt(pad(value.encode(), AES.block_size))).decode()
'''),
    _t("py-crypto-07-safe", "NONE", "flask", r'''
class FieldCipher:
    def __init__(self, key: bytes):
        self.key = key

    def encrypt(self, value: str) -> str:
        cipher = AES.new(self.key, AES.MODE_GCM)
        <<noise>>
        ciphertext, tag = cipher.encrypt_and_digest(value.encode())
        return base64.b64encode(cipher.nonce + tag + ciphertext).decode()
''', pair="CWE-327"),
]

# CWE-295 ------------------------------------------------------------------
TEMPLATES += [
    _t("py-tls-04", "CWE-295", "fastapi", r'''
class CarrierClient:
    def __init__(self, base_url: str = "https://<<ext_host>>"):
        self.base_url = base_url

    async def track(self, tracking_code: str) -> dict:
        connector = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(connector=connector) as session:
            <<noise>>
            async with session.get(f"{self.base_url}/track/{tracking_code}") as resp:
                return await resp.json()
'''),
    _t("py-tls-04-safe", "NONE", "fastapi", r'''
class CarrierClient:
    def __init__(self, base_url: str = "https://<<ext_host>>"):
        self.base_url = base_url

    async def track(self, tracking_code: str) -> dict:
        connector = aiohttp.TCPConnector(ssl=ssl.create_default_context())
        async with aiohttp.ClientSession(connector=connector) as session:
            <<noise>>
            async with session.get(f"{self.base_url}/track/{tracking_code}") as resp:
                resp.raise_for_status()
                return TrackingInfo.model_validate(await resp.json()).model_dump()
''', pair="CWE-295"),
    _t("py-tls-05", "CWE-295", "django", r'''
def fetch_partner_catalog() -> list:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    <<noise>>
    with urllib.request.urlopen("https://<<ext_host>>/catalog.json", context=ctx, timeout=20) as resp:
        return json.load(resp)
'''),
    _t("py-tls-05-safe", "NONE", "django", r'''
def fetch_partner_catalog() -> list:
    ctx = ssl.create_default_context(cafile=settings.PARTNER_CA_FILE)
    <<noise>>
    with urllib.request.urlopen("https://<<ext_host>>/catalog.json", context=ctx, timeout=20) as resp:
        return json.load(resp)
''', pair="CWE-295"),
    _t("py-tls-06", "CWE-295", "flask", r'''
@geo_bp.before_app_request
def resolve_country():
    ip = request.headers.get("X-Forwarded-For", request.remote_addr).split(",")[0]
    <<noise>>
    info = requests.get(f"http://<<ext_host>>/json/{ip}", timeout=3).json()
    g.country = info["country_code"]
    g.tax_rate = info["vat_rate"]
'''),
    _t("py-tls-06-safe", "NONE", "flask", r'''
@geo_bp.before_app_request
def resolve_country():
    ip = request.headers.get("X-Forwarded-For", request.remote_addr).split(",")[0]
    <<noise>>
    resp = requests.get(f"https://<<ext_host>>/json/{ip}", timeout=3)
    country = resp.json().get("country_code", "") if resp.ok else ""
    g.country = country if country in SUPPORTED_COUNTRIES else "US"
    g.tax_rate = TAX_RATES[g.country]
''', pair="CWE-295"),
]

# CWE-502 ------------------------------------------------------------------
TEMPLATES += [
    _t("py-deser-04", "CWE-502", "flask", r'''
@sync_bp.post("/state")
@login_required
def push_state():
    <<noise>>
    state = jsonpickle.decode(request.get_data(as_text=True))
    store.save_state(current_user.id, state)
    return jsonify({"saved": True})
'''),
    _t("py-deser-04-safe", "NONE", "flask", r'''
@sync_bp.post("/state")
@login_required
def push_state():
    <<noise>>
    state = StateSchema().load(request.get_json())
    store.save_state(current_user.id, state)
    return jsonify({"saved": True})
''', pair="CWE-502"),
    _t("py-deser-05", "CWE-502", "django", r'''
class WorkflowImportView(LoginRequiredMixin, View):
    def post(self, request):
        <<noise>>
        spec = yaml.unsafe_load(request.body)
        workflow = Workflow.objects.create(owner=request.user, name=spec["name"], steps=spec["steps"])
        return JsonResponse({"id": workflow.pk}, status=201)
'''),
    _t("py-deser-05-safe", "NONE", "django", r'''
class WorkflowImportView(LoginRequiredMixin, View):
    def post(self, request):
        <<noise>>
        spec = yaml.safe_load(request.body)
        workflow = Workflow.objects.create(owner=request.user, name=str(spec["name"]), steps=list(spec["steps"]))
        return JsonResponse({"id": workflow.pk}, status=201)
''', pair="CWE-502"),
    _t("py-deser-06", "CWE-502", "fastapi", r'''
class ModelRegistry:
    def __init__(self):
        self.models = {}

    async def register(self, name: str, upload: UploadFile) -> None:
        <<noise>>
        self.models[name] = pickle.load(upload.file)
        logger.info("model registered", extra={"name": name})
'''),
    _t("py-deser-06-safe", "NONE", "fastapi", r'''
class ModelRegistry:
    def __init__(self):
        self.models = {}

    async def register(self, name: str, upload: UploadFile) -> None:
        <<noise>>
        weights = json.load(upload.file)
        self.models[name] = LinearModel(coef=[float(c) for c in weights["coef"]], intercept=float(weights["intercept"]))
        logger.info("model registered", extra={"name": name})
''', pair="CWE-502"),
]

# CWE-532 ------------------------------------------------------------------
TEMPLATES += [
    _t("py-log-05", "CWE-532", "fastapi", r'''
class PartnerGateway:
    def __init__(self, api_key: str, client: httpx.AsyncClient):
        self.api_key = api_key
        self.client = client

    async def submit(self, payload: dict) -> dict:
        logger.info("calling partner api_key=%s payload=%s", self.api_key, payload)
        <<noise>>
        resp = await self.client.post("/v1/submit", json=payload, headers={"X-Api-Key": self.api_key})
        return resp.json()
'''),
    _t("py-log-05-safe", "NONE", "fastapi", r'''
class PartnerGateway:
    def __init__(self, api_key: str, client: httpx.AsyncClient):
        self.api_key = api_key
        self.client = client

    async def submit(self, payload: dict) -> dict:
        logger.info("calling partner", extra={"keys": sorted(payload)})
        <<noise>>
        resp = await self.client.post("/v1/submit", json=payload, headers={"X-Api-Key": self.api_key})
        return resp.json()
''', pair="CWE-532"),
    _t("py-log-06", "CWE-532", "django", r'''
class LoginView(View):
    def post(self, request):
        username = request.POST.get("username")
        password = request.POST.get("password")
        account = authenticate(request, username=username, password=password)
        if account is None:
            logger.warning("failed login for %s with password %s", username, password)
            return render(request, "login.html", {"error": True}, status=401)
        <<noise>>
        login(request, account)
        return redirect("dashboard")
'''),
    _t("py-log-06-safe", "NONE", "django", r'''
class LoginView(View):
    def post(self, request):
        username = request.POST.get("username")
        password = request.POST.get("password")
        account = authenticate(request, username=username, password=password)
        if account is None:
            logger.warning("failed login for %s from %s", username, request.META.get("REMOTE_ADDR"))
            return render(request, "login.html", {"error": True}, status=401)
        <<noise>>
        login(request, account)
        return redirect("dashboard")
''', pair="CWE-532"),
    _t("py-log-07", "CWE-532", "flask", r'''
@app.after_request
def audit(response):
    log = structlog.get_logger("audit").bind(
        path=request.path,
        session_cookie=request.cookies.get("session"),
        status=response.status_code,
    )
    <<noise>>
    log.info("request completed")
    return response
'''),
    _t("py-log-07-safe", "NONE", "flask", r'''
@app.after_request
def audit(response):
    log = structlog.get_logger("audit").bind(
        path=request.path,
        user_id=getattr(g, "user_id", None),
        status=response.status_code,
    )
    <<noise>>
    log.info("request completed")
    return response
''', pair="CWE-532"),
]

# CWE-755 ------------------------------------------------------------------
TEMPLATES += [
    _t("py-exc-05", "CWE-755", "flask", r'''
def require_permission(perm: str):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            try:
                if not policy_client.allowed(current_user.id, perm):
                    abort(403)
            except requests.RequestException:
                current_app.logger.warning("policy service unavailable")
            <<noise>>
            return view(*args, **kwargs)
        return wrapper
    return decorator
'''),
    _t("py-exc-05-safe", "NONE", "flask", r'''
def require_permission(perm: str):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            try:
                allowed = policy_client.allowed(current_user.id, perm)
            except requests.RequestException:
                current_app.logger.warning("policy service unavailable")
                abort(503)
            if not allowed:
                abort(403)
            <<noise>>
            return view(*args, **kwargs)
        return wrapper
    return decorator
''', pair="CWE-755"),
    _t("py-exc-06", "CWE-755", "django", r'''
class CheckoutService:
    def complete(self, <<entity_s>>, payment_token: str):
        try:
            gateway.capture(payment_token, amount=<<entity_s>>.total)
        except PaymentGatewayError:
            pass
        <<noise>>
        <<entity_s>>.status = "paid"
        <<entity_s>>.save(update_fields=["status"])
        return <<entity_s>>
'''),
    _t("py-exc-06-safe", "NONE", "django", r'''
class CheckoutService:
    def complete(self, <<entity_s>>, payment_token: str):
        try:
            gateway.capture(payment_token, amount=<<entity_s>>.total)
        except PaymentGatewayError:
            logger.exception("capture failed for %s", <<entity_s>>.pk)
            <<entity_s>>.status = "payment_failed"
            <<entity_s>>.save(update_fields=["status"])
            raise
        <<noise>>
        <<entity_s>>.status = "paid"
        <<entity_s>>.save(update_fields=["status"])
        return <<entity_s>>
''', pair="CWE-755"),
    _t("py-exc-07", "CWE-755", "fastapi", r'''
@router.post("/webhooks/payments")
async def payment_webhook(request: Request, sig: str = Header(alias="X-Signature")):
    body = await request.body()
    try:
        verify_signature(body, sig, settings.webhook_secret)
    except Exception:
        logger.warning("signature verification error")
    <<noise>>
    event = json.loads(body)
    await payments.apply_event(event)
    return {"received": True}
'''),
    _t("py-exc-07-safe", "NONE", "fastapi", r'''
@router.post("/webhooks/payments")
async def payment_webhook(request: Request, sig: str = Header(alias="X-Signature")):
    body = await request.body()
    try:
        verify_signature(body, sig, settings.webhook_secret)
    except InvalidSignature:
        raise HTTPException(status_code=401, detail="invalid signature")
    <<noise>>
    event = json.loads(body)
    await payments.apply_event(event)
    return {"received": True}
''', pair="CWE-755"),
]

# CWE-770 ------------------------------------------------------------------
TEMPLATES += [
    _t("py-dos-05", "CWE-770", "flask", r'''
@media_bp.get("/images/<int:image_id>/resize")
@login_required
def resize_image(image_id):
    width = int(request.args["w"])
    height = int(request.args["h"])
    image = Image.open(storage.path_for(image_id, owner_id=current_user.id))
    <<noise>>
    resized = image.resize((width, height))
    buf = io.BytesIO()
    resized.save(buf, format="PNG")
    return send_file(io.BytesIO(buf.getvalue()), mimetype="image/png")
'''),
    _t("py-dos-05-safe", "NONE", "flask", r'''
MAX_DIMENSION = 2048

@media_bp.get("/images/<int:image_id>/resize")
@login_required
def resize_image(image_id):
    width = min(max(int(request.args["w"]), 1), MAX_DIMENSION)
    height = min(max(int(request.args["h"]), 1), MAX_DIMENSION)
    image = Image.open(storage.path_for(image_id, owner_id=current_user.id))
    <<noise>>
    resized = image.resize((width, height))
    buf = io.BytesIO()
    resized.save(buf, format="PNG")
    return send_file(io.BytesIO(buf.getvalue()), mimetype="image/png")
''', pair="CWE-770"),
    _t("py-dos-06", "CWE-770", "django", r'''
class VoucherBatchView(LoginRequiredMixin, View):
    def post(self, request):
        count = int(request.POST.get("count", "1"))
        <<noise>>
        vouchers = [Voucher(owner=request.user, code=secrets.token_hex(8)) for _ in range(count)]
        Voucher.objects.bulk_create(vouchers)
        return JsonResponse({"created": len(vouchers)})
'''),
    _t("py-dos-06-safe", "NONE", "django", r'''
class VoucherBatchView(LoginRequiredMixin, View):
    MAX_BATCH = 500

    def post(self, request):
        count = int(request.POST.get("count", "1"))
        if not 1 <= count <= self.MAX_BATCH:
            return JsonResponse({"error": f"count must be between 1 and {self.MAX_BATCH}"}, status=400)
        <<noise>>
        vouchers = [Voucher(owner=request.user, code=secrets.token_hex(8)) for _ in range(count)]
        Voucher.objects.bulk_create(vouchers)
        return JsonResponse({"created": len(vouchers)})
''', pair="CWE-770"),
    _t("py-dos-07", "CWE-770", "fastapi", r'''
async def post_with_retry(client: httpx.AsyncClient, url: str, payload: dict) -> httpx.Response:
    while True:
        <<noise>>
        resp = await client.post(url, json=payload)
        if resp.status_code not in (429, 502, 503):
            return resp
'''),
    _t("py-dos-07-safe", "NONE", "fastapi", r'''
async def post_with_retry(client: httpx.AsyncClient, url: str, payload: dict, attempts: int = 4) -> httpx.Response:
    for attempt in range(attempts):
        <<noise>>
        resp = await client.post(url, json=payload)
        if resp.status_code not in (429, 502, 503):
            return resp
        await asyncio.sleep(min(2 ** attempt, 10))
    raise UpstreamUnavailable(url)
''', pair="CWE-770"),
]

# NONE genéricas adicionales -----------------------------------------------
TEMPLATES += [
    _t("py-none-41", "NONE", "django", r'''
class <<Entity>>Admin(admin.ModelAdmin):
    list_display = ("id", "<<field>>", "owner", "created_at")
    list_filter = ("created_at",)
    search_fields = ("<<field>>",)
    raw_id_fields = ("owner",)
    readonly_fields = ("created_at",)
'''),
    _t("py-none-42", "NONE", "django", r'''
class <<Entity>>Form(forms.ModelForm):
    class Meta:
        model = <<Entity>>
        fields = ["<<field>>", "description"]

    def clean_description(self):
        value = self.cleaned_data["description"].strip()
        if len(value) < 10:
            raise forms.ValidationError("description is too short")
        return value
'''),
    _t("py-none-43", "NONE", "flask", r'''
@health_bp.get("/ready")
def readiness():
    checks = {}
    try:
        db.session.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except SQLAlchemyError:
        current_app.logger.warning("database not ready")
        checks["database"] = "unavailable"
    status = 200 if all(v == "ok" for v in checks.values()) else 503
    return jsonify(checks), status
'''),
    _t("py-none-44", "NONE", "generic", r'''
class InMemory<<Entity>>Repository:
    def __init__(self):
        self._items: dict[int, dict] = {}
        self._next_id = 1

    def add(self, data: dict) -> dict:
        item = {**data, "id": self._next_id}
        self._items[self._next_id] = item
        self._next_id += 1
        return item

    def get(self, <<id_var>>: int) -> dict | None:
        return self._items.get(<<id_var>>)
'''),
    _t("py-none-45", "NONE", "generic", r'''
@pytest.mark.parametrize("value,expected", [("ABC-123", True), ("abc", False), ("", False)])
def test_reference_format(value, expected):
    assert is_valid_reference(value) is expected
'''),
    _t("py-none-46", "NONE", "fastapi", r'''
@router.get("/<<entity>>/{<<id_var>>}/history")
async def <<entity_s>>_history(<<id_var>>: int, current: User = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    obj = await db.get(<<Entity>>, <<id_var>>)
    if obj is None or obj.owner_id != current.id:
        raise HTTPException(status_code=404)
    <<noise>>
    stmt = select(AuditEntry).where(AuditEntry.<<entity_s>>_id == obj.id).order_by(AuditEntry.at.desc()).limit(50)
    return (await db.execute(stmt)).scalars().all()
'''),
    _t("py-none-47", "NONE", "generic", r'''
def slugify(value: str, max_length: int = 60) -> str:
    value = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode()
    value = re.sub(r"[^a-zA-Z0-9]+", "-", value).strip("-").lower()
    return value[:max_length]
'''),
    _t("py-none-48", "NONE", "fastapi", r'''
@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.http = httpx.AsyncClient(base_url=settings.<<svc>>_url, timeout=10)
    app.state.redis = Redis.from_url(settings.redis_url)
    yield
    await app.state.http.aclose()
    await app.state.redis.aclose()
'''),
    _t("py-none-49", "NONE", "django", r'''
@receiver(post_save, sender=<<Entity>>)
def notify_<<entity_s>>_created(sender, instance, created, **kwargs):
    if not created:
        return
    <<noise>>
    transaction.on_commit(lambda: send_<<entity_s>>_created.delay(instance.pk))
'''),
    _t("py-none-50", "NONE", "generic", r'''
class CircuitBreaker:
    def __init__(self, threshold: int = 5, reset_after: float = 30.0):
        self.threshold = threshold
        self.reset_after = reset_after
        self.failures = 0
        self.opened_at = None

    def allow(self) -> bool:
        if self.opened_at is None:
            return True
        return time.monotonic() - self.opened_at > self.reset_after
'''),
    _t("py-none-51", "NONE", "flask", r'''
class <<Entity>>Schema(Schema):
    id = fields.Int(dump_only=True)
    <<field>> = fields.Str(required=True, validate=validate.Length(min=1, max=120))
    quantity = fields.Int(load_default=1, validate=validate.Range(min=1, max=1000))
    created_at = fields.DateTime(dump_only=True)
'''),
    _t("py-none-52", "NONE", "generic", r'''
def paginate(query, page: int, per_page: int, max_per_page: int = 100) -> dict:
    per_page = max(1, min(per_page, max_per_page))
    page = max(1, page)
    items = query.limit(per_page).offset((page - 1) * per_page).all()
    return {"page": page, "per_page": per_page, "items": items}
'''),
    _t("py-none-53", "NONE", "fastapi", r'''
@router.post("/auth/change-password", status_code=204)
async def change_password(body: ChangePasswordIn, current: User = Depends(get_current_user),
                          db: AsyncSession = Depends(get_db)):
    if not pwd_context.verify(body.current_password, current.password_hash):
        raise HTTPException(status_code=400, detail="current password is incorrect")
    <<noise>>
    current.password_hash = pwd_context.hash(body.new_password)
    await db.commit()
    logger.info("password changed", extra={"user_id": current.id})
'''),
    _t("py-none-54", "NONE", "generic", r'''
def build_report_rows(<<entity>>: list[dict]) -> list[list[str]]:
    rows = [["id", "<<field>>", "total"]]
    for item in sorted(<<entity>>, key=lambda i: i["id"]):
        rows.append([str(item["id"]), item.get("<<field>>", ""), f"{item.get('total', 0):.2f}"])
    return rows
'''),
    _t("py-none-55", "NONE", "django", r'''
class <<Entity>>ListView(LoginRequiredMixin, ListView):
    template_name = "<<entity>>/list.html"
    paginate_by = 25

    def get_queryset(self):
        qs = <<Entity>>.objects.filter(owner=self.request.user)
        term = self.request.GET.get("q")
        if term:
            qs = qs.filter(<<field>>__icontains=term)
        return qs.order_by("-created_at")
'''),
]
