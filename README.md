# QuantumKey Lifecycle Manager

A centralized platform for secure cryptographic key lifecycle management. It supports AES, RSA, and ECC generation; encrypted-at-rest key material; rotation and revocation; RBAC; audit logs; dashboard analytics; compliance monitoring; and user administration.

## Repository layout

- `frontend/` — React, TypeScript, Vite, Tailwind CSS application.
- `backend/` — FastAPI, SQLAlchemy, PostgreSQL API and lifecycle services.
- `docker-compose.yml` — local PostgreSQL service.

## Quick start

1. Start Docker Desktop.
2. Start PostgreSQL:
   ```powershell
   docker-compose up -d postgres
   ```
3. Backend:
   ```powershell
   cd backend
   Copy-Item .env.example .env
   # Generate a Fernet key with: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   # Replace JWT_SECRET_KEY and FERNET_KEY in .env.
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   uvicorn app.main:app --reload
   ```
4. Frontend:
   ```powershell
   cd frontend
   Copy-Item .env.example .env
   npm install
   npm run dev
   ```

Open `http://localhost:5173`. The first registered user is granted the Admin role.

## API

- `POST /register`, `POST /login`, `POST /logout`
- `GET|POST /keys`, `PUT|DELETE /keys/{id}`
- `POST /keys/{id}/rotate`, `POST /keys/{id}/revoke`
- `GET /audit`, `GET|PUT /users`, `GET /dashboard`

Swagger documentation is available at `http://127.0.0.1:8000/docs`.

## Contributors

This project is developed and maintained by three equal contributors:

- **Premalatha** ([`@premalatha06`](https://github.com/premalatha06)) — Equal contributor; collaborated on project planning, implementation, testing, and documentation.
- **Aaradhana** ([`@Aaradhana28`](https://github.com/Aaradhana28)) — Equal contributor; collaborated on project planning, implementation, testing, and documentation.
- **Mohana Priya JK** ([`@MOHANAPRIYA43567`](https://github.com/MOHANAPRIYA43567)) — Equal contributor; collaborated on project planning, implementation, testing, and documentation.

## Security notes

Private material is encrypted with Fernet before persistence and is never included in key API responses. Passwords use bcrypt. JWTs are session tracked and invalidated at logout. For production, set unique secrets through a managed secret store, enable HTTPS, use database migrations, and replace startup schema creation with Alembic migrations.
