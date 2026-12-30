function createSessionController(tokenService) {
  return {
    createGuestSession(_request, response) {
      response.status(201).json({
        success: true,
        message: 'Guest session created.',
        data: tokenService.issueGuestToken(),
        meta: {},
      });
    },
  };
}

module.exports = { createSessionController };
