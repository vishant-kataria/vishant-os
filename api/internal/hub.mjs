import { hubAdmin } from '../../server/hub-admin.mjs';

export default function handler(req, res) {
  return hubAdmin(req, res, req.query?.action);
}
