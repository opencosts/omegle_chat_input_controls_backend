function createConfigController(iceConfigService) {
  return {
    getClientConfig(request, response) {
      response.json({
        success: true,
        message: 'Connection configuration fetched.',
        data: {
          iceServers: iceConfigService.getIceServers(request.guest.sub),
        },
        meta: {},
      });
    },
  };
}

module.exports = { createConfigController };
