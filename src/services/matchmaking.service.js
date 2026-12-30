const { randomUUID } = require('node:crypto');

function createMatchmakingService() {
  const waitingGuests = [];
  const guestStatus = new Map();
  const guestModes = new Map();

  function start(guestId, mode = 'text') {
    const current = guestStatus.get(guestId);
    if (current === 'waiting') {
      if (guestModes.get(guestId) !== mode) {
        const previousIndex = waitingGuests.indexOf(guestId);
        if (previousIndex !== -1) waitingGuests.splice(previousIndex, 1);
        guestModes.set(guestId, mode);
        waitingGuests.push(guestId);
      }
      return { status: 'waiting' };
    }
    if (current) {
      if (guestModes.get(guestId) !== mode) return { status: 'mode-conflict' };
      return { status: 'active', match: current };
    }

    const queueLength = waitingGuests.length;
    for (let index = 0; index < queueLength; index += 1) {
      const peerId = waitingGuests.shift();
      if (peerId === guestId || guestStatus.get(peerId) !== 'waiting') continue;
      if (guestModes.get(peerId) !== mode) {
        waitingGuests.push(peerId);
        continue;
      }

      const roomId = randomUUID();
      guestStatus.set(guestId, { roomId, peerId });
      guestStatus.set(peerId, { roomId, peerId: guestId });
      return { status: 'matched', match: { peerId, roomId } };
    }

    waitingGuests.push(guestId);
    guestStatus.set(guestId, 'waiting');
    guestModes.set(guestId, mode);
    return { status: 'waiting' };
  }

  function cancel(guestId) {
    const status = guestStatus.get(guestId);
    if (status === 'waiting') {
      guestStatus.delete(guestId);
      guestModes.delete(guestId);
      return { peerId: null, roomId: null };
    }

    if (!status) return { peerId: null, roomId: null };

    const peerStatus = guestStatus.get(status.peerId);
    guestStatus.delete(guestId);
    guestModes.delete(guestId);
    if (
      peerStatus
      && peerStatus !== 'waiting'
      && peerStatus.roomId === status.roomId
      && peerStatus.peerId === guestId
    ) {
      guestStatus.delete(status.peerId);
      guestModes.delete(status.peerId);
      return { peerId: status.peerId, roomId: status.roomId };
    }

    guestModes.delete(status.peerId);
    return { peerId: null, roomId: status.roomId };
  }

  function getMatch(guestId) {
    const status = guestStatus.get(guestId);
    return status && status !== 'waiting' ? status : null;
  }

  return { start, cancel, getMatch };
}

module.exports = { createMatchmakingService };
