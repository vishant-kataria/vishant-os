import { renderPage } from '../../server/pages.mjs';

export default function handler(req,res) {
  return renderPage(req,res,req.query.page);
}
