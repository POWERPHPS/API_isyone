from fastapi import FastAPI, HTTPException, Header
import sqlite3
from pydantic import BaseModel
from typing import Optional
from datetime import datetime

app = FastAPI(title="Isy.One - API Modelo Pull")

DB_NAME = "banco.db"

# Helper para conectar ao banco
def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row  # Permite acessar colunas pelo nome
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

# Modelos de dados para receber os JSONs do agente
class ResultResponse(BaseModel):
    log_id: int
    status_execucao: str # Ex: 'SUCESSO', 'ERRO'
    saida_terminal: Optional[str] = None
    erro_terminal: Optional[str] = None
    codigo_retorno: int


# ROTA 1: O Agente faz "Pull" para buscar comandos pendentes
@app.get("/api/agent/commands")
def pull_commands(x_agent_id: str = Header(...)):
    """
    O agente roda isso em loop (ex: a cada 10s).
    Busca se há comandos pendentes na fila de auditoria para o UUID dele.
    """
    conn = get_db()
    cursor = conn.cursor()
    
    # Busca o comando pendente mais antigo para este servidor
    cursor.execute('''
        SELECT l.id as log_id, c.nome_comando, c.script_path, c.tempo_limite_segundos
        FROM log_auditoria l
        JOIN comandos_permitidos c ON l.comando_id = c.id
        WHERE l.servidor_id = ? AND l.status_execucao = 'PENDENTE'
        ORDER BY l.executado_em ASC
        LIMIT 1
    ''', (x_agent_id,))
    
    comando = cursor.fetchone()
    
    if not comando:
        conn.close()
        return {"comando": None, "mensagem": "Nenhum comando pendente."}
    
    # Se achou, atualiza o status para 'ENVIADO' ou 'EM_EXECUCAO' para evitar duplicidade
    cursor.execute('''
        UPDATE log_auditoria 
        SET status_execucao = 'EM_EXECUCAO' 
        WHERE id = ?
    ''', (comando["log_id"],))
    
    conn.commit()
    conn.close()
    
    return {
        "comando": {
            "log_id": comando["log_id"],
            "nome": comando["nome_comando"],
            "script": comando["script_path"],
            "timeout": comando["tempo_limite_segundos"]
        }
    }


# ROTA 2: O Agente faz "Push" para devolver o resultado do script
@app.post("/api/agent/results")
def post_results(resultado: ResultResponse, x_agent_id: str = Header(...)):
    """
    Após executar o script no terminal da máquina local, 
    o agente devolve a resposta para cá.
    """
    conn = get_db()
    cursor = conn.cursor()
    
    # Verifica se o log pertence mesmo a esse servidor por segurança
    cursor.execute("SELECT id FROM log_auditoria WHERE id = ? AND servidor_id = ?", (resultado.log_id, x_agent_id))
    if not cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=404, detail="Log de execução não encontrado para este agente.")
    
    # Atualiza o log com o resultado final do terminal
    agora = datetime.utcnow().isoformat()
    cursor.execute('''
        UPDATE log_auditoria
        SET status_execucao = ?,
            saida_terminal = ?,
            erro_terminal = ?,
            codigo_retorno = ?,
            finalizado_em = ?
        WHERE id = ?
    ''', (
        resultado.status_execucao, 
        resultado.saida_terminal, 
        resultado.erro_terminal, 
        resultado.codigo_retorno, 
        agora,
        resultado.log_id
    ))
    
    conn.commit()
    conn.close()
    
    return {"status": "sucesso", "mensagem": "Resultado registrado."}