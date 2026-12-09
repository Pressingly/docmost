import { IsNotEmpty, IsOptional, IsString, MaxLength } from 'class-validator';

export class MintMcpTokenDto {
  @IsString()
  @IsNotEmpty()
  @MaxLength(16_384)
  idToken: string;

  @IsString()
  @IsNotEmpty()
  @MaxLength(16_384)
  accessToken: string;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  scope?: string;
}
