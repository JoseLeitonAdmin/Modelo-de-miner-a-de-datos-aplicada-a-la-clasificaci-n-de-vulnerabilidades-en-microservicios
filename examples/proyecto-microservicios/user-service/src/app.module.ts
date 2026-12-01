import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { TypeOrmModule } from '@nestjs/typeorm';
import { UsersModule } from './users/users.module';
import { AuthModule } from './auth/auth.module';

@Module({
  imports: [
    TypeOrmModule.forRoot({
      type: 'postgres',
      host: process.env.DB_HOST,
      username: process.env.DB_USER,
      password: process.env.DB_PASSWORD,
      database: 'users',
      autoLoadEntities: true,
    }),
    JwtModule.register({
      secret: 'nest-jwt-secret-2026-prod',
      signOptions: { expiresIn: '1h' },
    }),
    UsersModule,
    AuthModule,
  ],
})
export class AppModule {}
