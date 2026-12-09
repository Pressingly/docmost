import {
  BadRequestException,
  Body,
  CanActivate,
  Controller,
  ExecutionContext,
  ForbiddenException,
  Header,
  HttpCode,
  HttpStatus,
  Injectable,
  NotFoundException,
  Post,
  Req,
  ServiceUnavailableException,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import { FastifyRequest } from 'fastify';
import { Workspace } from '@docmost/db/types/entity.types';
import {
  HeaderBag,
  isValidEdgeSecret,
  MPASS_HEADERS,
  readSingleHeader,
} from './mpass-identity';
import { MCP_MINT_SECRET_HEADER } from './mpass-mcp.config';
import {
  McpMintRefusalReason,
  McpMintRefusedError,
  MpassMcpTokenService,
} from './mpass-mcp-token.service';
import { MintMcpTokenDto } from './dto/mint-mcp-token.dto';
import { SkipTransform } from '../../../common/decorators/skip-transform.decorator';

export const NOT_LINKED_MESSAGE =
  'No Docmost account is linked to this mPass identity yet. Open Docmost once in your browser, then try again.';

@Injectable()
export class McpMintSecretGuard implements CanActivate {
  constructor(private readonly tokenService: MpassMcpTokenService) {}

  canActivate(context: ExecutionContext): boolean {
    if (!this.tokenService.isEnabled()) throw new NotFoundException();

    const request = context.switchToHttp().getRequest<FastifyRequest>();
    const provided = readSingleHeader(
      request.headers as HeaderBag,
      MCP_MINT_SECRET_HEADER,
    );
    if (!isValidEdgeSecret(this.tokenService.getMintSecret(), provided)) {
      throw new UnauthorizedException();
    }
    return true;
  }
}

function toHttpError(reason: McpMintRefusalReason) {
  switch (reason) {
    case 'invalid-scope':
      return new BadRequestException(
        'scope must be "read", "write" or "read write"',
      );
    case 'invalid-id-token':
    case 'missing-user-claim':
      return new UnauthorizedException('invalid_id_token');
    case 'missing-access-token':
      return new ForbiddenException('missing_access_token');
    case 'invalid-access-token':
      return new ForbiddenException('invalid_access_token');
    case 'subject-mismatch':
      return new ForbiddenException('token_subject_mismatch');
    case 'not-linked':
      return new ForbiddenException(NOT_LINKED_MESSAGE);
    case 'verifier-unavailable':
      return new ServiceUnavailableException(
        'The mPass signing keys are unavailable, retry shortly.',
      );
    case 'corporate-tenant-mismatch':
    case 'inactive':
      return new ForbiddenException(
        'Your mPass account cannot access this workspace.',
      );
  }
}

function readAccessToken(request: FastifyRequest): string | null {
  return readSingleHeader(
    request.headers as HeaderBag,
    MPASS_HEADERS.accessToken,
  );
}

@Controller('mpass/mcp')
export class MpassMcpTokenController {
  constructor(private readonly tokenService: MpassMcpTokenService) {}

  @Post('token')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @SkipTransform()
  @UseGuards(McpMintSecretGuard)
  async mint(@Body() dto: MintMcpTokenDto, @Req() request: FastifyRequest) {
    const workspace = (request.raw as any).workspace as Workspace | undefined;
    if (!workspace) throw new NotFoundException('Workspace not found');

    try {
      const minted = await this.tokenService.mint(
        { idToken: dto.idToken, accessToken: readAccessToken(request) },
        workspace,
        dto.scope,
      );
      return {
        access_token: minted.accessToken,
        token_type: minted.tokenType,
        expires_in: minted.expiresIn,
        scope: minted.scope,
      };
    } catch (error) {
      if (error instanceof McpMintRefusedError) throw toHttpError(error.reason);
      throw error;
    }
  }
}
