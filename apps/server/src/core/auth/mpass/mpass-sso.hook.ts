import { INestApplication, Logger } from '@nestjs/common';
import { FastifyInstance } from 'fastify';
import { EnvironmentService } from '../../../integrations/environment/environment.service';
import { MpassSessionService } from './mpass-session.service';
import { isSafeLogoutUrl, MIN_EDGE_SECRET_LENGTH } from './mpass-identity';

export function assertMpassConfig(environmentService: EnvironmentService) {
  if (!environmentService.isMpassHeaderSso()) return;

  if (environmentService.isCloud()) {
    throw new Error('MPASS_HEADER_SSO is only supported on self-hosted');
  }
  if (environmentService.getMpassEdgeSecret().length < MIN_EDGE_SECRET_LENGTH) {
    throw new Error(
      `MPASS_EDGE_SECRET must be at least ${MIN_EDGE_SECRET_LENGTH} characters when MPASS_HEADER_SSO=true`,
    );
  }
  const logoutUrl = environmentService.getMpassLogoutUrl();
  if (logoutUrl && !isSafeLogoutUrl(logoutUrl)) {
    throw new Error('MPASS_LOGOUT_URL must be an absolute http(s) URL');
  }
}

export function registerMpassHeaderSso(app: INestApplication) {
  const environmentService = app.get(EnvironmentService);
  assertMpassConfig(environmentService);
  if (!environmentService.isMpassHeaderSso()) return;

  const sessionService = app.get(MpassSessionService);
  const fastify = app.getHttpAdapter().getInstance() as FastifyInstance;
  fastify.addHook('preHandler', async (request, reply) => {
    await sessionService.handle(request, reply);
    if (reply.sent) return reply;
  });

  new Logger('MpassHeaderSso').log('mPass header SSO enabled');
}
