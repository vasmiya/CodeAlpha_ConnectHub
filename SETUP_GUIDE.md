# ConnectHub — VS Code Setup & Run Guide (CodeAlpha Internship)

## 1. Prerequisites
- **Node.js** v20 or newer (`node -v`)
- **Visual Studio Code**
- **SQL Database**:
  - **Live AI Studio Preview**: Uses Cloud SQL for PostgreSQL via Drizzle ORM (`src/db/schema.ts`).
  - **Local MySQL 8.0+ Submission**: Complete MySQL DDL & seed script is included in `database/mysql_schema.sql`.

## 2. Open in VS Code & Install Dependencies
1. Extract or clone the **ConnectHub** folder and open it in **VS Code** (`File -> Open Folder`).
2. Open the integrated terminal (`Ctrl + \`` or `Terminal -> New Terminal`).
3. Install dependencies:
   ```bash
   npm install
   ```

## 3. Configure Environment Variables
1. Duplicate `.env.example` as `.env` in the root folder.
2. Fill in your database connection variables:
   ```env
   SQL_HOST=localhost
   SQL_USER=postgres
   SQL_PASSWORD=your_password
   SQL_DB_NAME=connecthub
   SQL_ADMIN_USER=postgres
   SQL_ADMIN_PASSWORD=your_password
   SESSION_SECRET=replace-with-a-random-32-char-secret
   ```

## 4. Initialize Database Tables
- **For PostgreSQL (Drizzle ORM)**:
  ```bash
  npx drizzle-kit push --config=src/db/drizzle.config.ts
  ```
- **For MySQL Workbench / CLI**:
  ```bash
  mysql -u root -p < database/mysql_schema.sql
  ```

## 5. Run the Full-Stack App
Start the Express.js API server + Vite frontend together on port `3000`:
```bash
npm run dev
```
Open **http://localhost:3000** in your browser.

## 6. REST API Endpoints Overview
- `POST /api/auth/register` — Create a new user account & profile
- `POST /api/auth/login` — Sign in with username/email and password
- `GET /api/auth/me` — Get current authenticated user profile (supports Firebase Auth & session tokens)
- `GET /api/posts` — Fetch Home Feed (`?mode=all|following`) or user posts (`?username=...`)
- `POST /api/posts` — Create a new post with caption, optional photo, and location
- `PUT /api/posts/:id` — Edit your own post
- `DELETE /api/posts/:id` — Delete your own post
- `POST /api/posts/:id/like` — Toggle like/unlike dynamically
- `POST /api/posts/:id/comments` — Add a comment
- `DELETE /api/comments/:id` — Delete your own comment
- `GET /api/users/search?q=` — Search users by username or name
- `GET /api/users/:username` — View any user's profile and posts
- `PUT /api/users/me` — Edit own profile picture, bio, username, location, and website
- `POST /api/users/:id/follow` — Follow or unfollow a user
- `GET /api/users/:id/followers` / `GET /api/users/:id/following` — List followers and following
- `GET /api/notifications` / `POST /api/notifications/read` — Activity notifications
