import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import { z } from 'zod';
import { optionalAuth, requireAuth, type AuthRequest } from './src/middleware/auth.ts';
import {
  hashPassword,
  isSafeImageUrl,
  normalizeWebsite,
  signSessionToken,
  verifyPassword,
} from './src/lib/security.ts';
import {
  createCommentRecord,
  createLocalUser,
  createPostRecord,
  deleteCommentRecord,
  deletePostRecord,
  findUserForLogin,
  getFeedPosts,
  getFollowersForUser,
  getFollowingForUser,
  getSuggestedUsers,
  getUserNotifications,
  getUserProfileWithStats,
  markAllNotificationsRead,
  searchUsersByQuery,
  togglePostLike,
  toggleUserFollow,
  updatePostRecord,
  updateUserProfile,
} from './src/db/queries.ts';

const PORT = Number(process.env['PORT'] || 3000);
const UPLOADS_DIR = path.resolve(process.cwd(), 'uploads');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

const registerSchema = z.object({
  username: z
    .string()
    .trim()
    .min(3, 'Username must be at least 3 characters.')
    .max(24, 'Username must be 24 characters or less.')
    .regex(/^[a-zA-Z0-9_]+$/, 'Username can only contain letters, numbers, and underscores.'),
  displayName: z
    .string()
    .trim()
    .min(2, 'Display name must be at least 2 characters.')
    .max(48, 'Display name must be 48 characters or less.'),
  email: z.string().trim().email('Please enter a valid email address.').max(120),
  password: z.string().min(6, 'Password must be at least 6 characters.').max(128),
  bio: z.string().max(240).optional(),
});

const loginSchema = z.object({
  identifier: z.string().trim().min(2, 'Enter your username or email.').max(120),
  password: z.string().min(1, 'Enter your password.').max(128),
});

const profileUpdateSchema = z.object({
  username: z
    .string()
    .trim()
    .min(3, 'Username must be at least 3 characters.')
    .max(24, 'Username must be 24 characters or less.')
    .regex(/^[a-zA-Z0-9_]+$/, 'Username can only contain letters, numbers, and underscores.'),
  displayName: z.string().trim().min(2, 'Display name must be at least 2 characters.').max(48),
  bio: z.string().max(240).default(''),
  location: z.string().max(64).default(''),
  website: z.string().max(120).default(''),
  avatarUrl: z.string().max(500).default(''),
  avatarTone: z.enum(['violet', 'sky', 'indigo', 'blue', 'purple', 'cyan']).default('violet'),
});

const postBodySchema = z.object({
  caption: z
    .string()
    .trim()
    .min(1, 'Please write a caption for your post.')
    .max(1200, 'Caption must be under 1,200 characters.'),
  imageUrl: z.string().max(500).default(''),
  location: z.string().max(80).default(''),
});

const commentBodySchema = z.object({
  content: z
    .string()
    .trim()
    .min(1, 'Comment cannot be empty.')
    .max(500, 'Comment must be under 500 characters.'),
});

const uploadBodySchema = z.object({
  dataUrl: z.string().min(20).max(5_000_000),
});

function parseNumericId(raw: string | string[] | undefined): number | null {
  const val = Array.isArray(raw) ? raw[0] : raw;
  if (!val || !/^\d+$/.test(val)) return null;
  const num = Number(val);
  return Number.isSafeInteger(num) && num > 0 ? num : null;
}

function detectImageType(buf: Buffer): { ext: string; mime: string } | null {
  if (buf.length < 12) return null;
  // JPEG
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { ext: '.jpg', mime: 'image/jpeg' };
  }
  // PNG
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47
  ) {
    return { ext: '.png', mime: 'image/png' };
  }
  // WEBP
  if (
    buf.toString('ascii', 0, 4) === 'RIFF' &&
    buf.toString('ascii', 8, 12) === 'WEBP'
  ) {
    return { ext: '.webp', mime: 'image/webp' };
  }
  return null;
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '6mb' }));

  // Serve safely uploaded user images
  app.get('/api/uploads/:filename', (req, res) => {
    const filename = req.params.filename;
    if (!/^[0-9a-f-]{36}\.(jpg|png|webp)$/.test(filename)) {
      res.status(400).json({ error: 'Invalid file name.' });
      return;
    }
    const resolvedPath = path.resolve(UPLOADS_DIR, filename);
    if (!resolvedPath.startsWith(UPLOADS_DIR + path.sep)) {
      res.status(403).json({ error: 'Forbidden.' });
      return;
    }
    if (!fs.existsSync(resolvedPath)) {
      res.status(404).json({ error: 'Image not found.' });
      return;
    }
    const ext = path.extname(filename);
    const mime =
      ext === '.png' ? 'image/png' : ext === '.webp' ? 'image/webp' : 'image/jpeg';
    res.setHeader('Content-Type', mime);
    res.setHeader('Cache-Control', 'public, max-age=604800');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    fs.createReadStream(resolvedPath).pipe(res);
  });

  app.post('/api/uploads', requireAuth, (req: AuthRequest, res) => {
    const parsed = uploadBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Please choose a valid image file (JPG, PNG, or WebP).' });
      return;
    }

    const match = /^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(
      parsed.data.dataUrl,
    );
    if (!match) {
      res.status(400).json({ error: 'Only JPG, PNG, and WebP images are supported.' });
      return;
    }

    const buffer = Buffer.from(match[2], 'base64');
    if (buffer.length > 3 * 1024 * 1024) {
      res.status(400).json({ error: 'Image size must be under 3 MB.' });
      return;
    }

    const detected = detectImageType(buffer);
    if (!detected) {
      res.status(400).json({ error: 'Invalid or corrupted image file.' });
      return;
    }

    const filename = `${crypto.randomUUID()}${detected.ext}`;
    const targetPath = path.resolve(UPLOADS_DIR, filename);
    if (!targetPath.startsWith(UPLOADS_DIR + path.sep)) {
      res.status(400).json({ error: 'Upload path invalid.' });
      return;
    }

    try {
      fs.writeFileSync(targetPath, buffer);
      res.status(201).json({ url: `/api/uploads/${filename}` });
    } catch (error) {
      console.error('File write failed:', error);
      res.status(500).json({ error: 'Could not save uploaded image.' });
    }
  });

  // --- Auth Routes ---
  app.post('/api/auth/register', async (req, res) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid registration data.' });
      return;
    }

    try {
      const passwordHash = await hashPassword(parsed.data.password);
      const outcome = await createLocalUser({
        username: parsed.data.username,
        displayName: parsed.data.displayName,
        email: parsed.data.email,
        passwordHash,
        bio: parsed.data.bio,
      });

      if ('error' in outcome) {
        res.status(409).json({ error: outcome.error });
        return;
      }

      const token = signSessionToken(outcome.user.id, outcome.user.uid);
      const profile = await getUserProfileWithStats({ id: outcome.user.id }, outcome.user.id, true);
      res.status(201).json({ token, user: profile });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Registration failed.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/auth/login', async (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid credentials.' });
      return;
    }

    try {
      const user = await findUserForLogin(parsed.data.identifier);
      if (!user || !user.passwordHash) {
        res.status(401).json({ error: 'Invalid username/email or password.' });
        return;
      }

      const valid = await verifyPassword(parsed.data.password, user.passwordHash);
      if (!valid) {
        res.status(401).json({ error: 'Invalid username/email or password.' });
        return;
      }

      const token = signSessionToken(user.id, user.uid);
      const profile = await getUserProfileWithStats({ id: user.id }, user.id, true);
      res.json({ token, user: profile });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Sign-in failed.';
      res.status(500).json({ error: message });
    }
  });

  app.get('/api/auth/me', requireAuth, async (req: AuthRequest, res) => {
    try {
      const profile = await getUserProfileWithStats({ id: req.dbUser!.id }, req.dbUser!.id, true);
      res.json({ user: profile });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Could not fetch profile.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/auth/logout', (_req, res) => {
    res.json({ success: true });
  });

  // --- Users & Follow Routes ---
  app.get('/api/users/search', optionalAuth, async (req: AuthRequest, res) => {
    try {
      const q = typeof req.query['q'] === 'string' ? req.query['q'] : '';
      const results = await searchUsersByQuery(q, req.dbUser?.id ?? null);
      res.json({ users: results });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Search failed.';
      res.status(500).json({ error: message });
    }
  });

  app.get('/api/users/suggested', optionalAuth, async (req: AuthRequest, res) => {
    try {
      const results = await getSuggestedUsers(req.dbUser?.id ?? null);
      res.json({ users: results });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to load suggestions.';
      res.status(500).json({ error: message });
    }
  });

  app.put('/api/users/me', requireAuth, async (req: AuthRequest, res) => {
    const parsed = profileUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid profile fields.' });
      return;
    }

    if (!isSafeImageUrl(parsed.data.avatarUrl)) {
      res.status(400).json({ error: 'Avatar URL must be a valid image path or HTTPS URL.' });
      return;
    }

    try {
      const outcome = await updateUserProfile(req.dbUser!.id, {
        ...parsed.data,
        website: normalizeWebsite(parsed.data.website),
      });
      if ('error' in outcome) {
        res.status(409).json({ error: outcome.error });
        return;
      }

      const profile = await getUserProfileWithStats({ id: req.dbUser!.id }, req.dbUser!.id, true);
      res.json({ user: profile });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Profile update failed.';
      res.status(500).json({ error: message });
    }
  });

  app.get('/api/users/:username', optionalAuth, async (req: AuthRequest, res) => {
    try {
      const usernameParam = Array.isArray(req.params.username)
        ? req.params.username[0]
        : req.params.username;
      const profile = await getUserProfileWithStats(
        { username: usernameParam },
        req.dbUser?.id ?? null,
        req.dbUser?.username === usernameParam.toLowerCase(),
      );
      if (!profile) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }
      const userPosts = await getFeedPosts({
        viewerId: req.dbUser?.id ?? null,
        authorUsername: profile.username,
      });
      res.json({ user: profile, posts: userPosts });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to load user profile.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/users/:id/follow', requireAuth, async (req: AuthRequest, res) => {
    const targetId = parseNumericId(req.params.id);
    if (!targetId) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }

    try {
      const outcome = await toggleUserFollow(req.dbUser!.id, targetId);
      if (outcome.status !== 200) {
        res.status(outcome.status).json({ error: outcome.error });
        return;
      }
      res.json({
        following: outcome.following,
        followersCount: outcome.targetFollowersCount,
        viewerFollowingCount: outcome.viewerFollowingCount,
      });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Could not update follow status.';
      res.status(500).json({ error: message });
    }
  });

  app.get('/api/users/:id/followers', optionalAuth, async (req: AuthRequest, res) => {
    const targetId = parseNumericId(req.params.id);
    if (!targetId) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }
    try {
      const list = await getFollowersForUser(targetId, req.dbUser?.id ?? null);
      res.json({ users: list });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to load followers.';
      res.status(500).json({ error: message });
    }
  });

  app.get('/api/users/:id/following', optionalAuth, async (req: AuthRequest, res) => {
    const targetId = parseNumericId(req.params.id);
    if (!targetId) {
      res.status(400).json({ error: 'Invalid user ID.' });
      return;
    }
    try {
      const list = await getFollowingForUser(targetId, req.dbUser?.id ?? null);
      res.json({ users: list });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to load following list.';
      res.status(500).json({ error: message });
    }
  });

  // --- Posts, Likes & Comments Routes ---
  app.get('/api/posts', optionalAuth, async (req: AuthRequest, res) => {
    try {
      const mode = req.query['mode'] === 'following' ? 'following' : 'all';
      const username =
        typeof req.query['username'] === 'string' && req.query['username'].trim()
          ? req.query['username'].trim()
          : undefined;
      const list = await getFeedPosts({
        viewerId: req.dbUser?.id ?? null,
        mode,
        authorUsername: username,
      });
      res.json({ posts: list });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to load feed.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/posts', requireAuth, async (req: AuthRequest, res) => {
    const parsed = postBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid post content.' });
      return;
    }
    if (!isSafeImageUrl(parsed.data.imageUrl)) {
      res.status(400).json({ error: 'Image URL must be a valid uploaded photo or HTTPS URL.' });
      return;
    }

    try {
      const created = await createPostRecord(req.dbUser!.id, parsed.data);
      res.status(201).json({ post: created });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to publish post.';
      res.status(500).json({ error: message });
    }
  });

  app.put('/api/posts/:id', requireAuth, async (req: AuthRequest, res) => {
    const postId = parseNumericId(req.params.id);
    if (!postId) {
      res.status(400).json({ error: 'Invalid post ID.' });
      return;
    }

    const parsed = postBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid post content.' });
      return;
    }
    if (!isSafeImageUrl(parsed.data.imageUrl)) {
      res.status(400).json({ error: 'Image URL must be a valid uploaded photo or HTTPS URL.' });
      return;
    }

    try {
      const outcome = await updatePostRecord(postId, req.dbUser!.id, parsed.data);
      if (outcome.status !== 200) {
        res.status(outcome.status).json({ error: outcome.error });
        return;
      }
      res.json({ post: outcome.post });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to update post.';
      res.status(500).json({ error: message });
    }
  });

  app.delete('/api/posts/:id', requireAuth, async (req: AuthRequest, res) => {
    const postId = parseNumericId(req.params.id);
    if (!postId) {
      res.status(400).json({ error: 'Invalid post ID.' });
      return;
    }

    try {
      const outcome = await deletePostRecord(postId, req.dbUser!.id);
      if (outcome.status !== 200) {
        res.status(outcome.status).json({ error: outcome.error });
        return;
      }
      res.json({ deleted: true, id: postId });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to delete post.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/posts/:id/like', requireAuth, async (req: AuthRequest, res) => {
    const postId = parseNumericId(req.params.id);
    if (!postId) {
      res.status(400).json({ error: 'Invalid post ID.' });
      return;
    }

    try {
      const outcome = await togglePostLike(postId, req.dbUser!.id);
      if (outcome.status !== 200) {
        res.status(outcome.status).json({ error: outcome.error });
        return;
      }
      res.json({ liked: outcome.liked, likesCount: outcome.likesCount });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to update like.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/posts/:id/comments', requireAuth, async (req: AuthRequest, res) => {
    const postId = parseNumericId(req.params.id);
    if (!postId) {
      res.status(400).json({ error: 'Invalid post ID.' });
      return;
    }

    const parsed = commentBodySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid comment.' });
      return;
    }

    try {
      const outcome = await createCommentRecord(postId, req.dbUser!.id, parsed.data.content);
      if (outcome.status !== 201) {
        res.status(outcome.status).json({ error: outcome.error });
        return;
      }
      res.status(201).json({ comment: outcome.comment });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to post comment.';
      res.status(500).json({ error: message });
    }
  });

  app.delete('/api/comments/:id', requireAuth, async (req: AuthRequest, res) => {
    const commentId = parseNumericId(req.params.id);
    if (!commentId) {
      res.status(400).json({ error: 'Invalid comment ID.' });
      return;
    }

    try {
      const outcome = await deleteCommentRecord(commentId, req.dbUser!.id);
      if (outcome.status !== 200) {
        res.status(outcome.status).json({ error: outcome.error });
        return;
      }
      res.json({ deleted: true, id: commentId, postId: outcome.postId });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to delete comment.';
      res.status(500).json({ error: message });
    }
  });

  // --- Notifications Routes ---
  app.get('/api/notifications', requireAuth, async (req: AuthRequest, res) => {
    try {
      const items = await getUserNotifications(req.dbUser!.id);
      res.json({ notifications: items });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to load notifications.';
      res.status(500).json({ error: message });
    }
  });

  app.post('/api/notifications/read', requireAuth, async (req: AuthRequest, res) => {
    try {
      await markAllNotificationsRead(req.dbUser!.id);
      res.json({ success: true });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to update notifications.';
      res.status(500).json({ error: message });
    }
  });

  // 404 for unknown API paths
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  if (process.env['NODE_ENV'] !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ConnectHub server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start ConnectHub server:', err);
  process.exit(1);
});
