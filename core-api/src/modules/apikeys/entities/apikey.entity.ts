import { BaseEntity } from '@/common/entities/base.entity';
import { ApiKeyType } from '@/common/enums/enum';
import { ApiProperty } from '@nestjs/swagger';
import { IsUUID } from 'class-validator';
import { Column, Entity } from 'typeorm';

@Entity('api_keys')
export class ApiKey extends BaseEntity {
  @ApiProperty()
  @Column()
  name: string;

  /**
   * The key, encrypted with the active KEK so the workspace page can show it
   * again. Rows from before encryption hold the plain key until
   * `ApiKeysService.getCurrentApiKey` next reads them. Never compared: lookups
   * go through `keyHash`.
   */
  @Column()
  key: string;

  /** SHA-256 of the key (hex): what `findByKey` matches. */
  @Column({ type: 'varchar', length: 64, unique: true })
  keyHash: string;

  @ApiProperty({ enum: ApiKeyType })
  @Column({ type: 'varchar' })
  type: ApiKeyType;

  @Column({ nullable: true })
  @IsUUID()
  ref: string;

  @ApiProperty()
  @Column({ type: 'timestamp', nullable: true })
  revokedAt?: Date;

  @ApiProperty()
  @Column({ type: 'boolean', default: false })
  isRevoked: boolean;
}
