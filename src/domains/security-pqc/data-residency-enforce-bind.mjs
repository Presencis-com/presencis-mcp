export function bindDataResidencyRequest(_document, canonicalBody, helpers) {
  return receipt => {
    try {
      if (helpers.canonicalize(receipt.replay_input) === canonicalBody) return null;
    } catch {
      // Invalid replay input cannot bind to a submitted document.
    }
    return 'The signed residency replay input differs from the submitted declarations.';
  };
}
