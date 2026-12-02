import { Module } from '@nestjs/common';
import { MonitoringService } from './monitoring.service';
import { MonitoringController } from './monitoring.controller';
import { WazuhModule } from '../wazuh/wazuh.module';
import { RealtimeModule } from '../realtime/realtime.module';
import { FirewallModule } from '../firewall/firewall.module';

@Module({
  imports: [WazuhModule, RealtimeModule, FirewallModule],
  controllers: [MonitoringController],
  providers: [MonitoringService],
  exports: [MonitoringService],
})
export class MonitoringModule {}
