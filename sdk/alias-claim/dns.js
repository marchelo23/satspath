const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function sameJson(left, right, depth = 0) {
  if (left === right) return true;
  if (depth >= 64 || !left || !right || typeof left !== "object" ||
      typeof right !== "object" || Array.isArray(left) !== Array.isArray(right)) return false;
  const keys = Object.keys(left);
  return keys.length === Object.keys(right).length &&
    keys.every(key => Object.hasOwn(right, key) && sameJson(left[key], right[key], depth + 1));
}

export async function publishClaimDns({ alias, result, readPublishedProfile, publishTxt }) {
  const [user, domain, extra] = alias.split("@");
  const signed = result.signed_profile;
  const name = `${user}.user._bitcoin-payment.${domain}`;
  const pending = { status: "pending" };
  if (extra !== undefined || !label.test(user) || !domain?.includes(".") ||
      !domain.split(".").every(part => label.test(part)) || name.length > 253 ||
      signed?.profile?.alias !== alias || signed.profile.revoked) return pending;

  const url = `https://${domain}/.well-known/satspath/${user}`;
  try {
    const published = await readPublishedProfile(url);
    if (!sameJson(published, signed)) return pending;
    await publishTxt({
      type: "TXT", name, ttl: 300,
      content: `bitcoin:?sp-profile=${encodeURIComponent(url)}`,
    });
    return { status: "published", name };
  } catch {
    return pending;
  }
}
