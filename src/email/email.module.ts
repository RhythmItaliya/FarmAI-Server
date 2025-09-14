import { Module } from '@nestjs/common';
import { MongooseModule } from '@nestjs/mongoose';
import { ScheduleModule } from '@nestjs/schedule';
import { EmailService } from './email.service';
import { OTPService } from './otp.service';
import { OTPCleanupService } from './otp-cleanup.service';
import { OTP, OTPSchema } from './otp.schema';

@Module({
  imports: [
    MongooseModule.forFeature([{ name: OTP.name, schema: OTPSchema }]),
    ScheduleModule.forRoot(),
  ],
  providers: [EmailService, OTPService, OTPCleanupService],
  exports: [EmailService, OTPService],
})
export class EmailModule {}
