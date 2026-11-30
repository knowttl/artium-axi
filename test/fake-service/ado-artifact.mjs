const comment = Buffer.from([...Buffer.from('Synthetic artifact '), ...Array.from({ length: 256 }, (_, index) => index)])

export const adoArtifactZip = Buffer.concat([Buffer.from([0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  comment.length & 0xff, comment.length >> 8]), comment])
export const adoLargeArtifactBytes = 4 * 1024 * 1024 + 1
