import sqlite3
import uuid
from datetime import datetime

conn = sqlite3.connect("banco.db")
cursor = conn.cursor()
cursor.execute("PRAGMA foreign_keys = ON;")

# Tabela: clientes_servidores
cursor.execute('''
CREATE TABLE IF NOT EXISTS clientes_servidores (
    id TEXT PRIMARY KEY,
    nome_restaurante TEXT NOT NULL,
    slug_ifood TEXT UNIQUE NOT NULL,
    ip_local TEXT,
    api_key_hash TEXT NOT NULL,
    status_agente TEXT DEFAULT 'offline',
    versao_agente TEXT,
    ultimo_checkpoint TEXT,
    criado_em TEXT DEFAULT CURRENT_TIMESTAMP
);
''')

# Tabela: usuarios_suporte
cursor.execute('''
CREATE TABLE IF NOT EXISTS usuarios_suporte (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    senha_hash TEXT NOT NULL,
    nivel_acesso TEXT DEFAULT 'suporte',
    ativo INTEGER DEFAULT 1, -- SQLite não tem BOOLEAN nativo, usa-se 0 ou 1
    criado_em TEXT DEFAULT CURRENT_TIMESTAMP
);
''')

# Tabela: comandos_permitidos
cursor.execute('''
CREATE TABLE IF NOT EXISTS comandos_permitidos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome_comando TEXT UNIQUE NOT NULL,
    descricao TEXT,
    script_path TEXT NOT NULL,
    tempo_limite_segundos INTEGER DEFAULT 60,
    criado_em TEXT DEFAULT CURRENT_TIMESTAMP
);
''')

# Tabela: log_auditoria
cursor.execute('''
CREATE TABLE IF NOT EXISTS log_auditoria (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    servidor_id TEXT REFERENCES clientes_servidores(id) ON DELETE SET NULL,
    usuario_id INTEGER REFERENCES usuarios_suporte(id) ON DELETE SET NULL,
    comando_id INTEGER REFERENCES comandos_permitidos(id),
    status_execucao TEXT NOT NULL,
    saida_terminal TEXT,
    erro_terminal TEXT,
    codigo_retorno INTEGER,
    executado_em TEXT DEFAULT CURRENT_TIMESTAMP,
    finalizado_em TEXT
);
''')

# Tabela: log_auditoria
cursor.execute('''
CREATE TABLE IF NOT EXISTS log_auditoria (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    servidor_id TEXT REFERENCES clientes_servidores(id) ON DELETE SET NULL,
    usuario_id INTEGER REFERENCES usuarios_suporte(id) ON DELETE SET NULL,
    comando_id INTEGER REFERENCES comandos_permitidos(id),
    status_execucao TEXT NOT NULL,
    saida_terminal TEXT,
    erro_terminal TEXT,
    codigo_retorno INTEGER,
    executado_em TEXT DEFAULT CURRENT_TIMESTAMP,
    finalizado_em TEXT
);
''')

# Criação dos Índices
print("Criando índices...")
cursor.execute("CREATE INDEX IF NOT EXISTS idx_log_servidor ON log_auditoria(servidor_id);")
cursor.execute("CREATE INDEX IF NOT EXISTS idx_log_status ON log_auditoria(status_execucao);")
cursor.execute("CREATE INDEX IF NOT EXISTS idx_cliente_slug ON clientes_servidores(slug_ifood);")

# Populando os Comandos Permitidos (Ignora se já existirem)
print("Populando comandos permitidos...")
comandos = [
    ('CLEAN_LOGS', 'Limpeza de logs de cupons antigos para liberar espaço em disco.', '/opt/isyone/scripts/clean_logs.sh', 120),
    ('RESTART_DOCKER', 'Reinicia o container Docker do banco de dados local.', '/opt/isyone/scripts/restart_db.sh', 45),
    ('UPDATE_AGENT', 'Atualiza o Agente de Impressão Isy.One para a última versão.', '/opt/isyone/scripts/update_agent.sh', 300),
    ('CHECK_STATUS', 'Verifica o status dos containers e saúde do sistema.', '/opt/isyone/scripts/check_health.sh', 15)
]

cursor.executemany('''
INSERT OR IGNORE INTO comandos_permitidos (nome_comando, descricao, script_path, tempo_limite_segundos)
VALUES (?, ?, ?, ?);
''', comandos)

# Exemplo de como inserir um cliente gerando o UUID pelo Python
print("Inserindo cliente de exemplo...")
id_novo_cliente = str(uuid.uuid4()) # Gera o UUID v4 aqui no Python

try:
    cursor.execute('''
    INSERT OR IGNORE INTO clientes_servidores 
    (id, nome_restaurante, slug_ifood, ip_local, api_key_hash)
    VALUES (?, ?, ?, ?, ?);
    ''', (id_novo_cliente, 'Restaurante do Dev', 'restaurante-dev-123', '192.168.1.50', 'hash_fake_da_api_key'))
    
    print(f"Cliente inserido com o UUID: {id_novo_cliente}")
except sqlite3.IntegrityError as e:
    print(f"Cliente já existia ou erro de integridade: {e}")

# Salva as alterações e fecha a conexão
conn.commit()
conn.close()

print("Processo concluído com sucesso!")
