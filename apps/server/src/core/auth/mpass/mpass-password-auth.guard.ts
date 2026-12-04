import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
} from '@nestjs/common';
import { EnvironmentService } from '../../../integrations/environment/environment.service';

export const PASSWORD_AUTH_DISABLED_MESSAGE =
  'Password sign-in is disabled. Sign in with mPass.';

@Injectable()
export class MpassPasswordAuthGuard implements CanActivate {
  constructor(private readonly environmentService: EnvironmentService) {}

  canActivate(): boolean {
    if (this.environmentService.isMpassHeaderSso()) {
      throw new ForbiddenException(PASSWORD_AUTH_DISABLED_MESSAGE);
    }
    return true;
  }
}

@Injectable()
export class MpassManagedEmailGuard implements CanActivate {
  constructor(private readonly environmentService: EnvironmentService) {}

  canActivate(context: ExecutionContext): boolean {
    if (!this.environmentService.isMpassHeaderSso()) return true;

    const request = context.switchToHttp().getRequest();
    const requestedEmail = request.body?.email;
    const currentEmail = request.user?.user?.email;
    if (isEmailChange(requestedEmail, currentEmail)) {
      throw new ForbiddenException('Your email is managed by mPass.');
    }
    return true;
  }
}

function isEmailChange(requested: unknown, current: unknown): boolean {
  if (typeof requested !== 'string' || requested === '') return false;
  return requested.trim().toLowerCase() !== String(current ?? '').toLowerCase();
}
