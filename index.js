// server.js
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const twilio = require('twilio');
const { createClient } = require('@supabase/supabase-js');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(express.json());
app.use(cors());

// Initialize Supabase
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_KEY
);

// Initialize Stripe and Twilio
//const stripeClient = stripe(process.env.STRIPE_SECRET_KEY);
const twilioClient = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);

// Middleware for authentication
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, process.env.JWT_SECRET || 'your_jwt_secret_key_here', (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = user;
    next();
  });
};

// Helper function to calculate distance between two points
const calculateDistance = (lat1, lon1, lat2, lon2) => {
  const R = 6371; // Earth's radius in kilometers
  const dLat = (lat2 - lat1) * Math.PI / 180;
  const dLon = (lon2 - lon1) * Math.PI / 180;
  const a = Math.sin(dLat/2) * Math.sin(dLat/2) +
    Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) *
    Math.sin(dLon/2) * Math.sin(dLon/2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
  return R * c;
};

// Helper function to calculate fare
const calculateFare = (distance, duration, vehicleType) => {
  const baseFares = {
    sedan: 50,
    hatchback: 40,
    suv: 70,
    premium: 100
  };

  const perKmRates = {
    sedan: 12,
    hatchback: 10,
    suv: 15,
    premium: 20
  };

  const perMinuteRates = {
    sedan: 2,
    hatchback: 1.5,
    suv: 2.5,
    premium: 3
  };

  const baseFare = baseFares[vehicleType] || baseFares.sedan;
  const distanceFare = distance * (perKmRates[vehicleType] || perKmRates.sedan);
  const timeFare = duration * (perMinuteRates[vehicleType] || perMinuteRates.sedan);

  return {
    baseFare,
    distanceFare,
    timeFare,
    totalFare: baseFare + distanceFare + timeFare
  };
};

// Generate OTP
const generateOTP = () => {
  return Math.floor(100000 + Math.random() * 900000).toString();
};

// AUTHENTICATION ROUTES

// Sign Up
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { name, email, phone, password, role } = req.body;

    // Check if user already exists
    const { data: existingUser } = await supabase
      .from('users')
      .select('id')
      .or(`email.eq.${email},phone.eq.${phone}`)
      .single();

    if (existingUser) {
      return res.status(400).json({ error: 'User already exists with this email or phone' });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Create user
    const { data: user, error } = await supabase
      .from('users')
      .insert([{
        name,
        email,
        phone,
        password: hashedPassword,
        role: role || 'rider',
        is_phone_verified: false,
        is_email_verified: false,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString()
      }])
      .select()
      .single();

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    // Generate JWT token
    const token = jwt.sign(
      { userId: user.id, email: user.email, role: user.role },
      process.env.JWT_SECRET || 'your_jwt_secret_key_here',
      { expiresIn: '24h' }
    );

    res.status(201).json({
      message: 'User created successfully',
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        phone: user.phone,
        role: user.role,
        isPhoneVerified: user.is_phone_verified,
        isEmailVerified: user.is_email_verified
      }
    });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // Find user
    const { data: user, error } = await supabase
      .from('users')
      .select('*')
      .eq('email', email)
      .single();

    if (error || !user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Check password
    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Generate JWT token
    const token = jwt.sign(
      { userId: user.id, email: user.email, role: user.role },
      process.env.JWT_SECRET || 'your_jwt_secret_key_here',
      { expiresIn: '24h' }
    );

    res.json({
      message: 'Login successful',
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        phone: user.phone,
        role: user.role,
        isPhoneVerified: user.is_phone_verified,
        isEmailVerified: user.is_email_verified
      }
    });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// PHONE VERIFICATION ROUTES

// Send OTP
// PHONE VERIFICATION ROUTES

// Send OTP (no authentication required)
app.post('/api/auth/send-otp', async (req, res) => {
  try {
    let { phone } = req.body;
    
    if (!phone) {
      return res.status(400).json({ error: 'Phone number is required' });
    }

    // Normalize phone (Indian example)
    phone = phone.startsWith('+91') ? phone : `+91${phone}`;

    const otp = generateOTP().toString();
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString(); // 10 minutes

    // Store OTP in database
    const { error } = await supabase
      .from('otps')
      .insert([{
        phone,
        otp,
        expires_at: expiresAt,
        created_at: new Date().toISOString()
      }]);

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    console.log(`OTP for ${phone}: ${otp}`);
    
    res.json({ 
      message: 'OTP sent successfully (check server console)',
      otp 
    });
  } catch (error) {
    console.error('Send OTP error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Verify OTP
app.post('/api/auth/verify-otp', async (req, res) => {
  try {
    let { phone, otp } = req.body;

    // Normalize phone
    phone = phone.startsWith('+91') ? phone : `+91${phone}`;
    otp = otp.toString().trim();

    console.log('Verifying OTP:', { phone, otp });

    // DEBUG: Check what phone numbers exist in DB
    const { data: allOtps } = await supabase
      .from('otps')
      .select('phone, otp, created_at')
      .order('created_at', { ascending: false })
      .limit(10);
    
    console.log('Recent OTPs in DB:', allOtps);

    // Try to find OTP with flexible phone matching
    const { data: otpRecords } = await supabase
      .from('otps')
      .select('*')
      .or(`phone.eq.${phone},phone.eq.${phone.replace('+91', '')},phone.eq.${phone.replace('+', '')}`)
      .gte('expires_at', new Date().toISOString())
      .order('created_at', { ascending: false });

    console.log('Matching OTP records:', otpRecords);

    if (!otpRecords || otpRecords.length === 0) {
      return res.status(400).json({ error: 'Invalid or expired OTP' });
    }

    const otpRecord = otpRecords.find(record => record.otp === otp);

    if (!otpRecord) {
      return res.status(400).json({ 
        error: 'Invalid OTP',
        debug: { 
          availableOTPs: otpRecords.map(r => r.otp),
          providedOTP: otp 
        }
      });
    }

    // Mark user as verified
    const { error: updateError } = await supabase
      .from('users')
      .update({
        is_phone_verified: true,
        updated_at: new Date().toISOString()
      })
      .eq('phone', phone);

    if (updateError) {
      console.error('User update error:', updateError);
      return res.status(400).json({ error: updateError.message });
    }

    // Delete used OTP
    await supabase.from('otps').delete().eq('id', otpRecord.id);

    res.json({ message: 'Phone verified successfully' });
  } catch (err) {
    console.error('Verify OTP error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// RIDE BOOKING ROUTES

// Request a ride
app.post('/api/rides/request',authenticateToken, async (req, res) => {
  try {
    // Log the request for debugging
    console.log('Request body:', req.body);
    console.log('User:', req.user);

    // Validate request body
    const {
      pickupLocation,
      dropoffLocation,
      vehicleType
    } = req.body;

    if (!pickupLocation || !dropoffLocation || !vehicleType) {
      return res.status(400).json({ 
        error: 'Missing required fields: pickupLocation, dropoffLocation, vehicleType' 
      });
    }

    // Validate pickup location
    if (!pickupLocation.latitude || !pickupLocation.longitude || !pickupLocation.address) {
      return res.status(400).json({ 
        error: 'Invalid pickupLocation: latitude, longitude, and address are required' 
      });
    }

    // Validate dropoff location
    if (!dropoffLocation.latitude || !dropoffLocation.longitude || !dropoffLocation.address) {
      return res.status(400).json({ 
        error: 'Invalid dropoffLocation: latitude, longitude, and address are required' 
      });
    }

    // Check if user is authenticated
    if (!req.user || !req.user.userId) {
      return res.status(401).json({ error: 'User not authenticated' });
    }

    // Calculate distance using existing function (assuming it exists)
    const distance = calculateDistance(
      pickupLocation.latitude,
      pickupLocation.longitude,
      dropoffLocation.latitude,
      dropoffLocation.longitude
    );

    const estimatedDuration = Math.ceil(distance * 2.5);
    const fare = calculateFare(distance, estimatedDuration, vehicleType);

    console.log('Calculated values:', { distance, estimatedDuration, fare });

    // Create ride request
    const { data: ride, error } = await supabase
      .from('rides')
      .insert([{
        rider_id: req.user.userId,
        pickup_latitude: pickupLocation.latitude,
        pickup_longitude: pickupLocation.longitude,
        pickup_address: pickupLocation.address,
        dropoff_latitude: dropoffLocation.latitude,
        dropoff_longitude: dropoffLocation.longitude,
        dropoff_address: dropoffLocation.address,
        vehicle_type: vehicleType,
        status: 'requested',
        base_fare: fare.baseFare,
        distance_fare: fare.distanceFare,
        time_fare: fare.timeFare,
        total_fare: fare.totalFare,
        distance: distance,
        duration: estimatedDuration,
        payment_status: 'pending',
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString()
      }])
      .select()
      .single();

    if (error) {
      console.error('Supabase error:', error);
      return res.status(400).json({ error: error.message });
    }

    console.log('Ride created successfully:', ride);

    res.status(201).json({
      message: 'Ride requested successfully',
      ride: {
        id: ride.id,
        status: ride.status,
        pickupLocation: {
          latitude: ride.pickup_latitude,
          longitude: ride.pickup_longitude,
          address: ride.pickup_address
        },
        dropoffLocation: {
          latitude: ride.dropoff_latitude,
          longitude: ride.dropoff_longitude,
          address: ride.dropoff_address
        },
        vehicleType: ride.vehicle_type,
        fare: {
          baseFare: ride.base_fare,
          distanceFare: ride.distance_fare,
          timeFare: ride.time_fare,
          totalFare: ride.total_fare
        },
        distance: ride.distance,
        estimatedDuration: ride.duration
      }
    });
  } catch (error) {
    console.error('Unexpected error:', error);
    console.error('Stack trace:', error.stack);
    res.status(500).json({ 
      error: 'Internal server error',
      message: process.env.NODE_ENV === 'development' ? error.message : 'Something went wrong'
    });
  }
});


// Get available rides for drivers
app.get('/api/rides/available', authenticateToken ,async (req, res) => {
  try {
    if (req.user.role !== 'driver') {
      return res.status(403).json({ error: 'Access denied. Driver role required.' });
    }

    const { data: rides, error } = await supabase
      .from('rides')
      .select(`
        *,
        rider:users!rides_rider_id_fkey(name, phone, rating)
      `)
      .eq('status', 'requested')
      .order('created_at', { ascending: true });

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    const formattedRides = rides.map(ride => ({
      id: ride.id,
      rider: ride.rider,
      pickupLocation: {
        latitude: ride.pickup_latitude,
        longitude: ride.pickup_longitude,
        address: ride.pickup_address
      },
      dropoffLocation: {
        latitude: ride.dropoff_latitude,
        longitude: ride.dropoff_longitude,
        address: ride.dropoff_address
      },
      vehicleType: ride.vehicle_type,
      totalFare: ride.total_fare,
      distance: ride.distance,
      duration: ride.duration,
      createdAt: ride.created_at
    }));

    res.json({ rides: formattedRides });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Accept a ride (driver)
app.post('/api/rides/:rideId/accept', authenticateToken, async (req, res) => {
  try {
    if (req.user.role !== 'driver') {
      return res.status(403).json({ error: 'Access denied. Driver role required.' });
    }

    const { rideId } = req.params;

    // Check if ride exists and is available
    const { data: ride, error: fetchError } = await supabase
      .from('rides')
      .select('*')
      .eq('id', rideId)
      .eq('status', 'requested')
      .single();

    if (fetchError || !ride) {
      return res.status(404).json({ error: 'Ride not found or no longer available' });
    }

    // Update ride with driver
    const { data: updatedRide, error } = await supabase
      .from('rides')
      .update({
        driver_id: req.user.userId,
        status: 'accepted',
        updated_at: new Date().toISOString()
      })
      .eq('id', rideId)
      .select()
      .single();

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    res.json({
      message: 'Ride accepted successfully',
      ride: {
        id: updatedRide.id,
        status: updatedRide.status,
        riderId: updatedRide.rider_id,
        driverId: updatedRide.driver_id
      }
    });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Start ride
app.post('/api/rides/:rideId/start', authenticateToken, async (req, res) => {
  try {
    const { rideId } = req.params;

    // Update ride status
    const { data: updatedRide, error } = await supabase
      .from('rides')
      .update({
        status: 'in_progress',
        ride_start_time: new Date().toISOString(),
        updated_at: new Date().toISOString()
      })
      .eq('id', rideId)
      .eq('driver_id', req.user.userId)
      .select()
      .single();

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    res.json({
      message: 'Ride started successfully',
      ride: {
        id: updatedRide.id,
        status: updatedRide.status,
        startTime: updatedRide.ride_start_time
      }
    });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Complete ride
app.post('/api/rides/:rideId/complete', authenticateToken, async (req, res) => {
  try {
    const { rideId } = req.params;

    // Update ride status
    const { data: updatedRide, error } = await supabase
      .from('rides')
      .update({
        status: 'completed',
        ride_end_time: new Date().toISOString(),
        updated_at: new Date().toISOString()
      })
      .eq('id', rideId)
      .eq('driver_id', req.user.userId)
      .select()
      .single();

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    res.json({
      message: 'Ride completed successfully',
      ride: {
        id: updatedRide.id,
        status: updatedRide.status,
        endTime: updatedRide.ride_end_time,
        totalFare: updatedRide.total_fare
      }
    });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get user's ride history
app.get('/api/rides/history', authenticateToken, async (req, res) => {
  try {
    let query = supabase
      .from('rides')
      .select(`
        *,
        rider:users!rides_rider_id_fkey(name, phone),
        driver:users!rides_driver_id_fkey(name, phone, vehicle_make, vehicle_model, vehicle_color, license_plate)
      `)
      .order('created_at', { ascending: false });

    if (req.user.role === 'rider') {
      query = query.eq('rider_id', req.user.userId);
    } else {
      query = query.eq('driver_id', req.user.userId);
    }

    const { data: rides, error } = await query;

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    const formattedRides = rides.map(ride => ({
      id: ride.id,
      status: ride.status,
      rider: ride.rider,
      driver: ride.driver,
      pickupLocation: {
        latitude: ride.pickup_latitude,
        longitude: ride.pickup_longitude,
        address: ride.pickup_address
      },
      dropoffLocation: {
        latitude: ride.dropoff_latitude,
        longitude: ride.dropoff_longitude,
        address: ride.dropoff_address
      },
      vehicleType: ride.vehicle_type,
      totalFare: ride.total_fare,
      paymentStatus: ride.payment_status,
      distance: ride.distance,
      duration: ride.duration,
      riderRating: ride.rider_rating,
      driverRating: ride.driver_rating,
      createdAt: ride.created_at,
      completedAt: ride.ride_end_time
    }));

    res.json({ rides: formattedRides });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// PAYMENT ROUTES

// Process cash payment
app.post('/api/payments/process', authenticateToken, async (req, res) => {
  try {
    const { rideId, paymentMethod } = req.body;

    if (!['cash', 'wallet'].includes(paymentMethod)) {
      return res.status(400).json({ error: 'Only cash and wallet payments are supported' });
    }

    // Update ride payment status
    const { error } = await supabase
      .from('rides')
      .update({
        payment_method: paymentMethod,
        payment_status: 'paid',
        updated_at: new Date().toISOString()
      })
      .eq('id', rideId)
      .eq('rider_id', req.user.userId);

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    res.json({
      message: 'Payment processed successfully',
      paymentMethod,
      paymentStatus: 'paid'
    });
  } catch (error) {
    console.error('Payment error:', error);
    res.status(500).json({ error: 'Payment processing failed' });
  }
});

// Get payment history
app.get('/api/payments/history', authenticateToken, async (req, res) => {
  try {
    const { data: rides, error } = await supabase
      .from('rides')
      .select('id, total_fare, payment_method, payment_status, created_at, pickup_address, dropoff_address')
      .eq('rider_id', req.user.userId)
      .eq('payment_status', 'paid')
      .order('created_at', { ascending: false });

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    const payments = rides.map(ride => ({
      id: ride.id,
      amount: ride.total_fare,
      paymentMethod: ride.payment_method,
      status: ride.payment_status,
      date: ride.created_at,
      rideDetails: {
        pickup: ride.pickup_address,
        dropoff: ride.dropoff_address
      }
    }));

    res.json({ payments });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// USER PROFILE ROUTES

// Get user profile
app.get('/api/users/profile', authenticateToken, async (req, res) => {
  try {
    const { data: user, error } = await supabase
      .from('users')
      .select('id, name, email, phone, role, is_phone_verified, is_email_verified, profile_picture, rating, total_rides, vehicle_make, vehicle_model, vehicle_color, license_plate, vehicle_type')
      .eq('id', req.user.userId)
      .single();

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    res.json({ user });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Update user profile
app.put('/api/users/profile', authenticateToken, async (req, res) => {
  try {
    const { name, profilePicture, vehicleInfo } = req.body;
    
    let updateData = {
      updated_at: new Date().toISOString()
    };

    if (name) updateData.name = name;
    if (profilePicture) updateData.profile_picture = profilePicture;

    // If user is a driver and vehicleInfo is provided
    if (req.user.role === 'driver' && vehicleInfo) {
      updateData.vehicle_make = vehicleInfo.make;
      updateData.vehicle_model = vehicleInfo.model;
      updateData.vehicle_year = vehicleInfo.year;
      updateData.license_plate = vehicleInfo.licensePlate;
      updateData.vehicle_color = vehicleInfo.color;
      updateData.vehicle_type = vehicleInfo.vehicleType;
    }

    const { data: user, error } = await supabase
      .from('users')
      .update(updateData)
      .eq('id', req.user.userId)
      .select()
      .single();

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    res.json({
      message: 'Profile updated successfully',
      user
    });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Rating system
app.post('/api/rides/:rideId/rate', authenticateToken, async (req, res) => {
  try {
    const { rideId } = req.params;
    const { rating, ratingType } = req.body; // ratingType: 'rider' or 'driver'

    if (rating < 1 || rating > 5) {
      return res.status(400).json({ error: 'Rating must be between 1 and 5' });
    }

    let updateData = { updated_at: new Date().toISOString() };
    
    if (ratingType === 'rider' && req.user.role === 'driver') {
      updateData.rider_rating = rating;
    } else if (ratingType === 'driver' && req.user.role === 'rider') {
      updateData.driver_rating = rating;
    } else {
      return res.status(400).json({ error: 'Invalid rating type for user role' });
    }

    const { error } = await supabase
      .from('rides')
      .update(updateData)
      .eq('id', rideId);

    if (error) {
      return res.status(400).json({ error: error.message });
    }

    res.json({ message: 'Rating submitted successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Health check
app.get('/api/health', (req, res) => {
  res.json({ 
    status: 'OK', 
    message: 'Uber Clone API is running',
    timestamp: new Date().toISOString()
  });
});

// Start server
app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
  console.log(`Health check: http://localhost:${PORT}/api/health`);
});

module.exports = app;
