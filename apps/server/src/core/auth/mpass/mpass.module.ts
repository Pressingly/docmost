import { Module } from '@nestjs/common';
import { TokenModule } from '../token.module';
import { MpassAccountService } from './mpass-account.service';
import { MpassSessionService } from './mpass-session.service';

@Module({
  imports: [TokenModule],
  providers: [MpassAccountService, MpassSessionService],
  exports: [MpassSessionService],
})
export class MpassModule {}
