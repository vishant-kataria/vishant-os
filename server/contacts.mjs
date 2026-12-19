// Old snapshots predate support settings and used the owner's personal mailbox.
export function contacts(social) {
  const legacy = social?.support === undefined && social?.email === 'vishantkataria161@gmail.com';
  return {
    email: legacy ? 'hello@vishant.me' : social?.email || 'hello@vishant.me',
    support: social?.support || 'support@vishant.me'
  };
}
