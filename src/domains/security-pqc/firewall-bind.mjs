export function bindFirewallRequest(document, canonicalBody, { canonicalize }) {
  return receipt => {
    try {
      if (receipt.request_id === document.request_id && canonicalize(receipt.replay_input) === canonicalBody) return null;
    } catch {
      // The generic binding verifies the request digest before this hook.
    }
    return 'The signed firewall replay input differs from the submitted request.';
  };
}
