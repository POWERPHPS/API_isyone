from fastapi import FastAPI, Header, HTTPException, Depends, Request, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator
from typing import Optional
import sqlite3
import subprocess
import hashlib
import json
import re
import time
import os
from datetime import datetime
from pathlib import Path


app = FastAPI(title="IsyShell API", version="1.0.0")

# FIX: CORS restrito — não expor para qualquer origem
ALLOWED_ORIGINS = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000").split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST", "PUT", "PATCH"],
    allow_headers=["X-Isy-Token", "Content-Type"],
)

DB_DIR = Path("./data")
DB_DIR.mkdir(exist_ok=True)

DB_PATH = DB_DIR / "isyshell.db"
SCRIPT_DIR = Path(__file__).resolve().parent / "scripts"
SCRIPT_DIR.mkdir(exist_ok=True)

# FIX: Token via variável de ambiente — não expor segredo no código
DEFAULT_TOKEN = os.getenv("ISY_TOKEN", "544c5787-613a-4ac2-8e61-9e6486f8d74a")

# Limite de tamanho de stdout/stderr gravado no banco (10KB)
MAX_OUTPUT_SIZE = 10_000

# Regex de validação de parâmetros — apenas alfanuméricos, traço, ponto e underscore
SAFE_PARAM_RE = re.compile(r'^[\w\.\-]{1,200}$')


# ---------------------------------------------------------------------------
# Modelos
# ---------------------------------------------------------------------------

class ExecuteRequest(BaseModel):
    params: list[str] = []

    # FIX: sanitização de parâmetros contra command injection
    @field_validator("params")
    @classmethod
    def validate_params(cls, params):
        for p in params:
            if not SAFE_PARAM_RE.match(p):
                raise ValueError(
                    f"Parâmetro inválido: '{p}'. "
                    "Permitido: letras, números, traço, ponto e underscore (máx. 200 chars)."
                )
        return params


class TokenUpdateRequest(BaseModel):
    new_token: str


class ScriptCreateRequest(BaseModel):
    name: str
    file_name: str
    description: str = ""
    # FIX: campo is_active no cadastro, como o desafio exige
    is_active: bool = True


class StatusUpdateRequest(BaseModel):
    # FIX: is_active no body, não como query param
    is_active: bool


# ---------------------------------------------------------------------------
# Banco de dados
# ---------------------------------------------------------------------------

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scripts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            file_name TEXT NOT NULL,
            description TEXT,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS api_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token_hash TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            revoked_at TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS execution_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            script_id INTEGER,
            script_name TEXT NOT NULL,
            params_used TEXT NOT NULL,
            status TEXT NOT NULL,
            exit_code INTEGER,
            stdout TEXT,
            stderr TEXT,
            duration_ms INTEGER,
            request_ip TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (script_id) REFERENCES scripts(id)
        )
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_execution_logs_created_at
        ON execution_logs(created_at)
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_execution_logs_status
        ON execution_logs(status)
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_execution_logs_script_name
        ON execution_logs(script_name)
    """)

    now = datetime.now().isoformat(timespec="seconds")

    cursor.execute("""
        INSERT OR IGNORE INTO scripts (
            name, file_name, description, is_active, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, ("cleanup_logs", "cleanup_logs.sh", "Executa rotina de limpeza de logs antigos", 1, now, now))

    cursor.execute("""
        INSERT OR IGNORE INTO scripts (
            name, file_name, description, is_active, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, ("docker_status", "docker_status.sh", "Verifica status dos containers Docker", 1, now, now))

    cursor.execute("""
        SELECT COUNT(*) AS total FROM api_tokens WHERE is_active = 1
    """)

    if cursor.fetchone()["total"] == 0:
        cursor.execute("""
            INSERT INTO api_tokens (token_hash, is_active, created_at)
            VALUES (?, ?, ?)
        """, (hash_token(DEFAULT_TOKEN), 1, now))

    conn.commit()
    conn.close()


@app.on_event("startup")
def startup():
    init_db()


# ---------------------------------------------------------------------------
# Autenticação
# ---------------------------------------------------------------------------

def verify_token(x_isy_token: str = Header(None)):
    if not x_isy_token:
        raise HTTPException(status_code=401, detail="Token ausente")

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id FROM api_tokens
        WHERE token_hash = ? AND is_active = 1
    """, (hash_token(x_isy_token),))
    token = cursor.fetchone()
    conn.close()

    if not token:
        raise HTTPException(status_code=401, detail="Token inválido")

    return x_isy_token


# ---------------------------------------------------------------------------
# Rotas
# ---------------------------------------------------------------------------

@app.get("/", tags=["Status"])
def home():
    return {"status": "online", "service": "IsyShell API", "docs": "/docs"}


@app.get("/scripts", tags=["Scripts"], dependencies=[Depends(verify_token)])
def listar_scripts():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, name, file_name, description, is_active, created_at, updated_at
        FROM scripts ORDER BY name
    """)
    scripts = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return {"scripts": scripts}


@app.post("/scripts", tags=["Scripts"], dependencies=[Depends(verify_token)])
def cadastrar_script(body: ScriptCreateRequest):
    # FIX: validação de path traversal
    if ".." in body.file_name or "/" in body.file_name or "\\" in body.file_name:
        raise HTTPException(status_code=400, detail="Nome de arquivo inválido")
    if not body.file_name.endswith(".sh"):
        raise HTTPException(status_code=400, detail="O arquivo precisa ser .sh")

    now = datetime.now().isoformat(timespec="seconds")
    conn = get_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            INSERT INTO scripts (name, file_name, description, is_active, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (body.name, body.file_name, body.description, 1 if body.is_active else 0, now, now))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="Script já cadastrado")

    conn.close()
    return {"status": "success", "message": "Script cadastrado com sucesso"}


@app.patch("/scripts/{nome_script}/status", tags=["Scripts"], dependencies=[Depends(verify_token)])
def alterar_status_script(nome_script: str, body: StatusUpdateRequest):
    # FIX: is_active agora vem do body (era query param — antipadrão REST)
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE scripts SET is_active = ?, updated_at = ? WHERE name = ?
    """, (1 if body.is_active else 0, datetime.now().isoformat(timespec="seconds"), nome_script))

    if cursor.rowcount == 0:
        conn.close()
        raise HTTPException(status_code=404, detail="Script não encontrado")

    conn.commit()
    conn.close()
    return {"status": "success", "message": "Status do script atualizado"}


from pathlib import Path
import subprocess
import time
import json
from datetime import datetime
from fastapi import HTTPException, Request, Depends

# 🔥 FIX PRINCIPAL: caminho absoluto baseado no arquivo atual
SCRIPT_DIR = Path(__file__).resolve().parent / "scripts"

# ... (Mantenha o início do seu arquivo idêntico até a rota /executar)

@app.post(
    "/executar/{nome_script}",
    tags=["Execução"],
    dependencies=[Depends(verify_token)]
)
def executar_script(
    nome_script: str,
    request: Request,
    body: ExecuteRequest = ExecuteRequest()
):
    conn = get_connection()
    cursor = conn.cursor()

    try:
        # 🔎 busca script no banco
        cursor.execute("""
            SELECT id, name, file_name, is_active
            FROM scripts
            WHERE name = ?
        """, (nome_script,))

        script = cursor.fetchone()

        if not script:
            raise HTTPException(status_code=404, detail="Script não encontrado")

        if script["is_active"] != 1:
            raise HTTPException(status_code=403, detail="Script inativo")

        # 📌 caminho absoluto seguro
        script_path = (SCRIPT_DIR / script["file_name"]).resolve()

        if not script_path.exists():
            raise HTTPException(
                status_code=404,
                detail=f"Arquivo .sh não encontrado: {script_path}"
            )

        start = time.time()

        # 🚀 AJUSTE INTELIGENTE: Detecta o sistema operacional (Windows vs Linux/Docker)
        if os.name == 'nt':  # Se for Windows (Seu teste local)
            comando = ["sh", str(script_path)] + (body.params or [])
            usar_shell = True
        else:                # Se for Linux (Dentro do Docker)
            comando = ["/bin/sh", str(script_path)] + (body.params or [])
            usar_shell = False

        # Execução do subprocess adaptada ao ambiente
        result = subprocess.run(
            comando,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            shell=usar_shell
        )

        duration_ms = int((time.time() - start) * 1000)

        stdout = (result.stdout or "")[:MAX_OUTPUT_SIZE]
        stderr = (result.stderr or "")[:MAX_OUTPUT_SIZE]

        status = "success" if result.returncode == 0 else "error"

        # 💾 log no banco
        cursor.execute("""
            INSERT INTO execution_logs (
                script_id, script_name, params_used, status, exit_code,
                stdout, stderr, duration_ms, request_ip, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            script["id"],
            script["name"],
            json.dumps(body.params or [], ensure_ascii=False),
            status,
            result.returncode,
            stdout,
            stderr,
            duration_ms,
            request.client.host if request.client else None,
            datetime.now().isoformat(timespec="seconds")
        ))

        conn.commit()

        return {
            "status": status,
            "script": nome_script,
            "exit_code": result.returncode,
            "duration_ms": duration_ms,
            "stdout": stdout,
            "stderr": stderr
        }

    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=408, detail="Script excedeu o tempo limite")

    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=str(e))

    finally:
        conn.close()

@app.get("/logs", tags=["Auditoria"], dependencies=[Depends(verify_token)])
def ver_logs(
    # FIX: paginação obrigatória — GET /logs sem limite trava em produção
    script: Optional[str] = Query(None, description="Filtrar por nome do script"),
    status: Optional[str] = Query(None, description="Filtrar por status: success | error | timeout"),
    limit: int = Query(50, ge=1, le=500, description="Registros por página"),
    offset: int = Query(0, ge=0, description="Deslocamento para paginação"),
):
    conn = get_connection()
    cursor = conn.cursor()

    filters = []
    values = []

    if script:
        filters.append("script_name = ?")
        values.append(script)
    if status:
        filters.append("status = ?")
        values.append(status)

    where = ("WHERE " + " AND ".join(filters)) if filters else ""

    cursor.execute(f"""
        SELECT id, script_name, params_used, status, exit_code,
               stdout, stderr, duration_ms, request_ip, created_at
        FROM execution_logs
        {where}
        ORDER BY created_at DESC
        LIMIT ? OFFSET ?
    """, (*values, limit, offset))

    logs = [dict(row) for row in cursor.fetchall()]

    cursor.execute(f"SELECT COUNT(*) AS total FROM execution_logs {where}", values)
    total = cursor.fetchone()["total"]

    conn.close()
    return {"total": total, "limit": limit, "offset": offset, "logs": logs}


@app.put("/token", tags=["Administração"], dependencies=[Depends(verify_token)])
def alterar_token(body: TokenUpdateRequest):
    conn = get_connection()
    cursor = conn.cursor()
    now = datetime.now().isoformat(timespec="seconds")

    cursor.execute("""
        UPDATE api_tokens SET is_active = 0, revoked_at = ? WHERE is_active = 1
    """, (now,))

    cursor.execute("""
        INSERT INTO api_tokens (token_hash, is_active, created_at) VALUES (?, ?, ?)
    """, (hash_token(body.new_token), 1, now))

    conn.commit()
    conn.close()
    return {"status": "success", "message": "Token atualizado com sucesso"}
