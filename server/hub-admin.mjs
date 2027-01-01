// Drop-in Stage 3 Hub internal admin handler for ../vishant-os/server/hub-admin.mjs.
// Reuses native ../vishant-os backend handlers, validation, and 32-hex md5 revisions directly,
// while enforcing Ed25519 grants, live Hub session/epoch/kid/15m-2h verification, and
// independent action-specific central approval verification on sensitive mutations.

import { githubLink, queryDatabase } from './database.mjs';
import { projectLink } from '../projects/links.mjs';
import { manageApps } from './apps.mjs';
import { manageStudio, serveWallpaper } from './studio.mjs';
import { ownerPreview as defaultOwnerPreview, preparePreview as defaultPreparePreview, removePreview as defaultRemovePreview } from './project-assets.mjs';
import { managePortfolio, portfolioImage, portfolioStore } from './portfolio.mjs';
import {
  OsHubAuthError,
  stripApprovalMeta,
  verifyOsCentralApprovalRequest,
  verifyOsHubGrantRequest,
  verifyOsHubLogoutRequest,
} from './hub-auth.mjs';

// Exact native revision formula from server/auth/admin.mjs
const PROJECT_REVISION = 'md5(jsonb_build_array(type,name,local_url,deployed_url,project_path,start_cmd,drive_link,screenshot,status,featured,github_url,description,tags)::text)';
const fail = (status, message, code = 'OS_ERROR') => Object.assign(new Error(message), { status, code });

function resolveBodyLimit(action, data) {
  if (action === 'portfolio' && data?.action === 'replace-cv') return 2_900_000;
  if (['studio', 'projects', 'portfolio'].includes(action)) return 710_000;
  if (action === 'apps') return 65_536;
  return 16_384;
}

function defaultSql(query, params) {
  return queryDatabase(process.env.PROJECTS_DATABASE_URL, query, params);
}

export async function hubAdmin(req, res, action, deps = {}) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');

  const env = deps.env || process.env;
  const sql = deps.sql || defaultSql;
  const pfStore = deps.portfolioStore || portfolioStore(sql, deps.assetStorage);
  const ownerPreview = deps.ownerPreview || defaultOwnerPreview;
  const preparePreview = deps.preparePreview || defaultPreparePreview;
  const removePreview = deps.removePreview || defaultRemovePreview;

  const reply = (status, body) => {
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(body));
  };

  try {
    const method = req.method || 'GET';

    // 1. Back-channel logout from Hub (revokes only Hub-linked owner_sessions, preserving standalone native logins)
    if (action === 'logout') {
      if (method !== 'POST') throw fail(405, 'Unsupported method', 'METHOD_NOT_ALLOWED');
      const rawBody = typeof req.rawBody === 'string'
        ? req.rawBody
        : JSON.stringify(req.body ?? {});
      const payload = verifyOsHubLogoutRequest(req, rawBody, { env });
      let removed;
      if (payload.all) {
        removed = await sql(
          `DELETE FROM public.owner_sessions WHERE hub_session_id IS NOT NULL RETURNING digest`,
          [],
        );
      } else if (payload.sessionId) {
        removed = await sql(
          `DELETE FROM public.owner_sessions WHERE hub_session_id = $1 RETURNING digest`,
          [payload.sessionId],
        );
      } else {
        removed = [];
      }
      await sql(
        `INSERT INTO public.owner_history(event) VALUES ($1)`,
        [payload.all ? 'Signed out everywhere (Hub)' : 'Signed out (Hub)'],
      ).catch(() => {});
      return reply(200, { ok: true, revokedCount: removed.length });
    }

    // 2. Content-Type and body size enforcement matching native owner-session.mjs
    const data = req.body ?? {};
    if ((['POST', 'PATCH'].includes(method) || (method === 'DELETE' && ['apps', 'projects'].includes(action)))
        && req.headers?.['content-type']?.split(';')[0]?.trim().toLowerCase() !== 'application/json') {
      throw fail(415, 'Expected JSON', 'UNSUPPORTED_MEDIA_TYPE');
    }
    if (Buffer.byteLength(JSON.stringify(data), 'utf8') > resolveBodyLimit(action, data)) {
      throw fail(413, 'Request too large', 'PAYLOAD_TOO_LARGE');
    }

    // 3. Determine required grant scope & whether single-use write jti consumption applies
    const isPortfolioLoad = action === 'portfolio' && method === 'POST' && data?.action === 'load';
    const isRead =
      method === 'GET' ||
      (action === 'project' && method === 'POST') ||
      isPortfolioLoad;
    const requiredScope = isRead ? 'os.read' : 'os.write';

    // 4. Verify Ed25519 grant + live Hub session/epoch/kid/OS-window + atomic write jti
    const grant = await verifyOsHubGrantRequest(req, sql, {
      requiredScope,
      consumeWrite: !isRead,
      env,
    });

    // 5. Private owner asset reads (reusing native serveWallpaper & portfolioImage)
    if (action === 'wallpaper' && method === 'GET') {
      return await serveWallpaper(res, sql, req.query?.id, true, req.query?.size || 'desktop');
    }
    if (action === 'portfolio-image' && method === 'GET') {
      return await portfolioImage(res, pfStore, req.query?.id, true);
    }

    // 6. Change history & owner activity history (reusing exact native SQL)
    if (action === 'changes' && method === 'GET') {
      return reply(200, await sql('SELECT change_id::text AS id,changed_at,operation,previous,published FROM public.app_changes ORDER BY change_id DESC LIMIT 50', []));
    }
    if (action === 'history' && method === 'GET') {
      return reply(200, await sql('SELECT occurred_at,event FROM public.owner_history ORDER BY occurred_at DESC LIMIT 20', []));
    }

    // 7. Portfolio management (reusing native managePortfolio directly)
    if (action === 'portfolio' && method === 'POST') {
      return reply(200, await managePortfolio(pfStore, stripApprovalMeta(data)));
    }

    // 8. Studio management (GET read; PATCH requires independent central approval!)
    if (action === 'studio') {
      if (!['GET', 'PATCH'].includes(method)) throw fail(405, 'Unsupported method', 'METHOD_NOT_ALLOWED');
      if (method === 'PATCH') {
        const cleanBody = stripApprovalMeta(data);
        await verifyOsCentralApprovalRequest(req, sql, {
          grant,
          expectedAction: 'os.studio.update',
          expectedMethod: 'PATCH',
          expectedTarget: 'studio',
          expectedVersion: typeof cleanBody.revision === 'string' ? cleanBody.revision : null,
          expectedBody: cleanBody,
          env,
        });
        const updated = await manageStudio(sql, method, cleanBody);
        await sql(`INSERT INTO public.owner_history(event) VALUES ('Confirmed sensitive action (Hub)')`, []).catch(() => {});
        return reply(200, updated);
      }
      return reply(200, await manageStudio(sql, method, {}));
    }

    // 9. Applications management (GET read; POST/PATCH/DELETE require independent central approval!)
    if (action === 'apps') {
      if (!['GET', 'POST', 'PATCH', 'DELETE'].includes(method)) throw fail(405, 'Unsupported method', 'METHOD_NOT_ALLOWED');
      if (method !== 'GET') {
        const cleanBody = stripApprovalMeta(data);
        const appAction = method === 'POST' ? 'os.apps.create' : method === 'PATCH' ? 'os.apps.update' : 'os.apps.delete';
        const appId = typeof cleanBody.id === 'string' ? cleanBody.id.trim() : '';
        await verifyOsCentralApprovalRequest(req, sql, {
          grant,
          expectedAction: appAction,
          expectedMethod: method,
          expectedTarget: `app:${appId}`,
          expectedVersion: method === 'POST' ? null : (typeof cleanBody.revision === 'string' ? cleanBody.revision : null),
          expectedBody: cleanBody,
          env,
        });
        const result = await manageApps(sql, method, cleanBody);
        await sql(`INSERT INTO public.owner_history(event) VALUES ('Confirmed sensitive action (Hub)')`, []).catch(() => {});
        return reply(method === 'POST' ? 201 : 200, result);
      }
      return reply(200, await manageApps(sql, method, {}));
    }

    // 10. Private project detail (exact native 32-hex md5 revision)
    if (action === 'project' && method === 'POST') {
      if (!Number.isSafeInteger(data.id) || data.id <= 0) throw fail(400, 'Invalid project ID', 'INVALID_PROJECT_ID');
      const [project] = await sql(
        `SELECT id,name,type,deployed_url,local_url,project_path,start_cmd,drive_link,screenshot,status,featured,github_url,description,tags,${PROJECT_REVISION} AS revision FROM public.projects WHERE id=$1`,
        [data.id],
      );
      if (!project) throw fail(404, 'Project not found', 'PROJECT_NOT_FOUND');
      if (project.screenshot) project.screenshot = await ownerPreview(project.screenshot);
      return reply(200, project);
    }

    // 11. Projects CRUD (exact native validation + 32-hex md5 optimistic revision; DELETE requires central approval!)
    if (action !== 'projects' || !['GET', 'POST', 'PATCH', 'DELETE'].includes(method)) {
      throw fail(405, 'Unsupported request', 'METHOD_NOT_ALLOWED');
    }
    if (method === 'GET') {
      return reply(200, await sql('SELECT id,name,type,status,featured,github_url,description,tags FROM public.projects ORDER BY id', []));
    }

    const cleanBody = stripApprovalMeta(data);
    if (method !== 'POST') {
      if (!Number.isSafeInteger(cleanBody.id) || cleanBody.id <= 0) throw fail(400, 'Invalid project ID', 'INVALID_PROJECT_ID');
      if (typeof cleanBody.revision !== 'string' || !/^[0-9a-f]{32}$/.test(cleanBody.revision)) {
        throw fail(409, 'Refresh the project list and open the project again.', 'REVISION_CONFLICT');
      }
    }

    let rows;
    let previous;
    let next;
    if (method === 'DELETE') {
      await verifyOsCentralApprovalRequest(req, sql, {
        grant,
        expectedAction: 'os.projects.delete',
        expectedMethod: 'DELETE',
        expectedTarget: `project:${cleanBody.id}`,
        expectedVersion: cleanBody.revision,
        expectedBody: cleanBody,
        env,
      });
      rows = await sql(
        `DELETE FROM public.projects WHERE id=$1 AND ${PROJECT_REVISION}=$2 RETURNING id,screenshot`,
        [cleanBody.id, cleanBody.revision],
      );
      previous = rows[0]?.screenshot;
    } else {
      const fields = ['type', 'name', 'localUrl', 'deployedUrl', 'projectPath', 'startCmd', 'driveLink'].map((key) => cleanBody[key] ?? '');
      if (fields.some((v) => typeof v !== 'string' || v.length > 2048) || !cleanBody.name?.trim() || !['local', 'deployed'].includes(cleanBody.type)) {
        throw fail(400, 'Invalid project fields', 'OS_VALIDATION_ERROR');
      }
      fields[1] = fields[1].trim();
      const { status = 'active', featured = false, github_url = '', description = '', tags = [] } = cleanBody;
      if (!['active', 'development', 'archived', 'hidden'].includes(status) ||
          typeof featured !== 'boolean' || (featured && status !== 'active')) {
        throw fail(400, 'Only active projects can be featured.', 'OS_VALIDATION_ERROR');
      }
      if (typeof github_url !== 'string' || (github_url && !githubLink(github_url))) {
        throw fail(400, 'Enter an HTTPS GitHub repository URL.', 'OS_VALIDATION_ERROR');
      }
      if (typeof description !== 'string' || description.length > 1000 || !Array.isArray(tags) || tags.length > 12 ||
          tags.some((tag) => typeof tag !== 'string' || !tag.trim() || tag.length > 32)) {
        throw fail(400, 'Use at most 1,000 characters and 12 tags of up to 32 characters.', 'OS_VALIDATION_ERROR');
      }
      if (cleanBody.type === 'deployed' && (status === 'active' || cleanBody.deployedUrl) && !projectLink(cleanBody.deployedUrl)) {
        throw fail(400, 'Enter a public HTTPS project link without a username or password.', 'OS_VALIDATION_ERROR');
      }
      if (cleanBody.localUrl && !projectLink(cleanBody.localUrl, true)) {
        throw fail(400, 'Local links must use localhost, 127.0.0.1 or [::1].', 'OS_VALIDATION_ERROR');
      }
      if (cleanBody.driveLink && !projectLink(cleanBody.driveLink)) {
        throw fail(400, 'Enter an HTTPS download link without a username or password.', 'OS_VALIDATION_ERROR');
      }
      if (cleanBody.type === 'local' ? cleanBody.deployedUrl : cleanBody.localUrl || cleanBody.driveLink || cleanBody.projectPath || cleanBody.startCmd) {
        throw fail(400, 'Remove fields that do not match the project type.', 'OS_VALIDATION_ERROR');
      }
      const shot = cleanBody.screenshot;
      if (shot !== undefined && shot !== null && typeof shot !== 'string') {
        throw fail(400, 'Invalid screenshot', 'OS_VALIDATION_ERROR');
      }
      if (method === 'PATCH') {
        const [current] = await sql(`SELECT screenshot FROM public.projects WHERE id=$1 AND ${PROJECT_REVISION}=$2`, [cleanBody.id, cleanBody.revision]);
        if (!current) throw fail(409, 'This project changed or was removed. Reopen it before making changes.', 'REVISION_CONFLICT');
        previous = current.screenshot;
      }
      next = await preparePreview(previous, shot, status === 'hidden');
      fields.push(next);
      fields.push(status, featured, github_url, description.trim(), JSON.stringify([...new Set(tags.map((tag) => tag.trim()))]));
      rows = method === 'POST'
        ? await sql(
            `INSERT INTO public.projects(type,name,local_url,deployed_url,project_path,start_cmd,drive_link,screenshot,status,featured,github_url,description,tags)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb) RETURNING id`,
            fields,
          )
        : await sql(
            `UPDATE public.projects SET type=$1,name=$2,local_url=$3,deployed_url=$4,project_path=$5,start_cmd=$6,drive_link=$7,screenshot=COALESCE($8,screenshot),
             status=$9,featured=$10,github_url=$11,description=$12,tags=$13::jsonb WHERE id=$14 AND ${PROJECT_REVISION}=$15 RETURNING id`,
            [...fields, cleanBody.id, cleanBody.revision],
          );
    }

    if (!rows.length) {
      await removePreview(next).catch(() => {});
      throw fail(409, 'This project changed or was removed. Reopen it before making changes.', 'REVISION_CONFLICT');
    }
    if (method === 'DELETE') {
      await sql(`INSERT INTO public.owner_history(event) VALUES ('Confirmed sensitive action (Hub)')`, []).catch(() => {});
    }
    const result = { id: rows[0].id };
    if (previous && (next != null || method === 'DELETE')) {
      try { await removePreview(previous); }
      catch { result.assetWarning = 'Saved. Removal from Azure failed. Check image storage.'; }
    }
    return reply(method === 'POST' ? 201 : 200, result);
  } catch (error) {
    if (error instanceof OsHubAuthError) {
      return reply(error.status, { error: error.message, code: error.code });
    }
    const status = Number.isInteger(error?.status) ? error.status : 500;
    const code = typeof error?.code === 'string' && /^[A-Z0-9_]+$/.test(error.code) ? error.code : (status === 409 ? 'REVISION_CONFLICT' : 'OS_ERROR');
    return reply(status, { error: error?.status ? error.message : 'Database request failed', code });
  }
}
