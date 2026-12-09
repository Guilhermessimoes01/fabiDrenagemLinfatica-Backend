# Serviços Python

O serviço `auth_service` emite tokens administrativos com validade limitada. O serviço `records_service` armazena as fichas criptografadas e valida os tokens antes de permitir acesso administrativo. Cada processo pode ser iniciado e implantado separadamente.

A área administrativa também inclui um calendário de atendimentos. A API salva os agendamentos no PostgreSQL e criptografa nome, telefone e observações; a data e o horário ficam consultáveis para montar a agenda. Os horários são exclusivos, evitando dois agendamentos ativos no mesmo horário. O contato com a cliente e a confirmação são manuais: depois que a cliente confirmar, a Fabi marca o horário como confirmado na agenda. Não há integração ou envio automático por WhatsApp/n8n.

No formulário, os dados de identificação, objetivo, água e as respostas de saúde e hábitos são obrigatórios. Detalhes/comentários, pressão arterial não aferida e autorização de imagem continuam opcionais. A assinatura não é digitada no site: a ficha impressa tem campos para assinatura e data presencial.

Rotas administrativas do calendário (exigem token Bearer):

- `GET /admin/appointments?from_date=AAAA-MM-DD&to_date=AAAA-MM-DD` lista agendamentos no intervalo.
- `POST /admin/appointments` cria um agendamento com `client_name`, `phone`, `appointment_date`, `appointment_time` e `notes` opcional.
- `PATCH /admin/appointments/{appointment_id}` atualiza manualmente o status para `confirmed` ou `pending_confirmation`.

Depois de atualizar o código do serviço, reinicie `records_service` para carregar as novas rotas.

## Configuração local

1. Instale as dependências em um ambiente virtual: `pip install -r requirements.txt`.
2. Crie um banco PostgreSQL e copie a URL de conexão fornecida pelo serviço de banco. Copie `.env.example` para `.env` e preencha `DATABASE_URL` com essa URL. O serviço de fichas exige PostgreSQL; `RECORDS_DATABASE_PATH` não é utilizado.
3. Gere hash da senha: `python -m auth_service.password_hash`. Cole a saída em `ADMIN_PASSWORD_HASH`.
4. Gere a chave de criptografia Fernet e um segredo JWT usando o script abaixo; mantenha ambos somente no ambiente do backend.
5. Inicie cada serviço em um terminal separado. **Os dois comandos precisam ser executados dentro da pasta `backend`**, pois os módulos Python estão nela. Se o terminal estiver na raiz do projeto, entre nela primeiro com `Set-Location .\backend`:

```powershell
# Terminal 1 — executar dentro de backend
uvicorn auth_service.main:app --port 8001
# Terminal 2 — também executar dentro de backend
uvicorn records_service.main:app --port 8002
```

Deixe os dois terminais abertos enquanto usar o site. Para verificar se iniciaram, abra `http://127.0.0.1:8001/health` e `http://127.0.0.1:8002/health`. Acessar apenas `/` pode mostrar `404 Not Found`; isso é esperado, pois as APIs não têm página inicial.

Exemplo de geração segura de chaves:

```powershell
python -c "import secrets; print('AUTH_JWT_SECRET='+secrets.token_urlsafe(48)); from cryptography.fernet import Fernet; print('RECORDS_ENCRYPTION_KEY='+Fernet.generate_key().decode())"
```

Os serviços carregam `.env` automaticamente em desenvolvimento. Em produção, use um gerenciador de segredos. Nunca versione `.env`. Perder `RECORDS_ENCRYPTION_KEY` torna os dados criptografados irrecuperáveis.

Se a senha administrativa autentica, mas o site mostra “Banco de dados não configurado”, configure `DATABASE_URL` no ambiente do `records_service` (ou no `.env` local) e reinicie/reimplante esse serviço. A URL é diferente de `AUTH_JWT_SECRET` e não deve ser colocada em variáveis `VITE_*`.

## Segurança e produção

- Configure HTTPS, CORS com a origem exata do frontend e segredos exclusivos por ambiente.
- Proteja o PostgreSQL com backup criptografado, controle de acesso e política de retenção.
- Restrinja a rede: o serviço de identidade não precisa ser público na implantação; publique somente as rotas necessárias por um gateway/reverse proxy com rate limiting.
- Adicione MFA, auditoria de acessos e alterações, expiração/recuperação do código da cliente, consentimentos versionados e procedimento de exclusão/exportação antes do uso com clientes reais.
- O código de acesso é uma credencial portadora: é exibido uma vez após o envio. Oriente a cliente a guardá-lo em local seguro.
- Os segredos do backend nunca devem ser colocados em variáveis `VITE_*`; essas variáveis são compiladas e visíveis no navegador. Os dados das fichas são mantidos no banco criptografado, não em `.env`.
- A ficha é um apoio administrativo e não substitui avaliação médica nem orientação profissional. A implantação deve ser revisada conforme a LGPD e os requisitos jurídicos aplicáveis a dados pessoais sensíveis.
