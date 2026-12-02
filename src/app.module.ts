import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { TypeOrmModule } from '@nestjs/typeorm';
import { ScheduleModule } from '@nestjs/schedule';
import { ThrottlerModule } from '@nestjs/throttler';

import { AppController } from './app.controller';
import { AppService } from './app.service';

// Modules
import { AuthModule } from './auth/auth.module';
import { UsersModule } from './users/users.module';
import { AuditModule } from './audit/audit.module';
import { WazuhModule } from './wazuh/wazuh.module';
import { RealtimeModule } from './realtime/realtime.module';
import { ReportsModule } from './reports/reports.module';
import { AssistantModule } from './assistant/assistant.module';
import { FirewallModule } from './firewall/firewall.module';
import { MonitoringModule } from './monitoring/monitoring.module';

// Entities
import { User } from './users/entities/user.entity';
import { AuditLog } from './audit/entities/audit-log.entity';
import { Report } from './reports/entities/report.entity';
import { ConversationLog } from './assistant/entities/conversation-log.entity';
import { BlacklistEntry } from './firewall/entities/blacklist-entry.entity';
import { WhitelistEntry } from './firewall/entities/whitelist-entry.entity';
import { FirewallHistory } from './firewall/entities/firewall-history.entity';

@Module({
  imports: [
    ConfigModule.forRoot({ isGlobal: true }),
    ScheduleModule.forRoot(),
    ThrottlerModule.forRootAsync({
      imports: [ConfigModule],
      inject: [ConfigService],
      useFactory: (configService: ConfigService) => [
        {
          ttl: configService.get<number>('THROTTLE_TTL') || 60000,
          limit: configService.get<number>('THROTTLE_LIMIT') || 100,
        },
        {
          name: 'short',
          ttl: configService.get<number>('THROTTLE_SHORT_TTL') || 1000,
          limit: configService.get<number>('THROTTLE_SHORT_LIMIT') || 3,
        },
      ],
    }),
    TypeOrmModule.forRootAsync({
      imports: [ConfigModule],
      inject: [ConfigService],
      useFactory: (configService: ConfigService) => ({
        type: 'mysql',
        host: configService.get<string>('DB_HOST') || 'localhost',
        port: configService.get<number>('DB_PORT') || 3306,
        username: configService.get<string>('DB_USERNAME') || 'ids_app',
        password: configService.get<string>('DB_PASSWORD') || '',
        database: configService.get<string>('DB_DATABASE') || 'ids_ips_db',
        entities: [
          User,
          AuditLog,
          Report,
          ConversationLog,
          BlacklistEntry,
          WhitelistEntry,
          FirewallHistory,
        ],
        // synchronize: true should ONLY be used in development.
        // It automatically aligns the MySQL schema with TypeORM definitions on startup.
        synchronize: true,
      }),
    }),
    AuthModule,
    UsersModule,
    AuditModule,
    WazuhModule,
    RealtimeModule,
    ReportsModule,
    AssistantModule,
    FirewallModule,
    MonitoringModule,
  ],
  controllers: [AppController],
  providers: [AppService],
})
export class AppModule {}
