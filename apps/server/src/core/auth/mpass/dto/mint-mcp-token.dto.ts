import { IsNotEmpty, IsOptional, IsString, MaxLength } from 'class-validator';

export class MintMcpTokenDto {
  @IsString()
  @IsNotEmpty()
  @MaxLength(16_384)
  idToken: string;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  scope?: string;
}
